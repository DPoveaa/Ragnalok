"""Read map elevations and collision from .gat / data.grf, A* pathfinding and viewport projection."""

from dataclasses import dataclass
import heapq
import json
import math
import os
from pathlib import Path
import random
import re
import struct
import sys
from threading import Lock, Thread
import time
import unicodedata
import zlib

from grf_reader import GrfReader as PureGrfArchive


def _get_base_dir() -> Path:
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent


CELL_SIZE = 5.0


class Gat:
    def __init__(self, data, name="unknown"):
        self.data = data
        self.name = name
        if len(data) < 14:
            raise ValueError("Assinatura .gat inválida.")
        magic, self.width, self.height = struct.unpack_from("<6sII", data, 0)
        if not magic.startswith(b"GRAT"):
            raise ValueError("Assinatura .gat inválida.")
        expected_len = 14 + 20 * self.width * self.height
        if not self.width or not self.height or len(data) != expected_len:
            raise ValueError("Dimensões .gat inválidas.")
        cell_height = []
        cell_types = bytearray(self.width * self.height)
        row = []
        idx = 0
        for sw, se, nw, ne, cell_type in struct.iter_unpack("<ffffB3x", memoryview(self.data)[14:]):
            cell_types[idx] = cell_type
            idx += 1
            if math.isfinite(sw) and math.isfinite(se) and math.isfinite(nw) and math.isfinite(ne):
                h = (sw + se + nw + ne) * 0.25
            else:
                h = 0.0
            row.append(h)
            if len(row) == self.width:
                cell_height.append(row)
                row = []
        self.cell_height = cell_height
        self._wall_clearance = self._build_wall_clearance(cell_types)

    def _build_wall_clearance(self, cell_types=None):
        """Distância em oito direções até os tipos 1 e 5 e bordas de paredão vertical, limitada a três células."""
        width, height = self.width, self.height
        clearance = bytearray([3]) * (width * height)
        frontier_0 = []
        frontier_1 = []
        if cell_types is None:
            cell_types = (t for (t,) in struct.iter_unpack("<16xB3x", memoryview(self.data)[14:]))
        for idx, cell_type in enumerate(cell_types):
            if cell_type in (1, 5):
                clearance[idx] = 0
                frontier_0.append(idx)

        # Detecta paredões/degraus verticais (salto > 8.5 entre células vizinhas)
        cell_height = self.cell_height
        for y in range(height):
            row_h = cell_height[y]
            row_off = y * width
            next_row_h = cell_height[y + 1] if y + 1 < height else None
            for x in range(width):
                h_a = row_h[x]
                idx_a = row_off + x
                if x + 1 < width and abs(h_a - row_h[x + 1]) > 8.5:
                    if clearance[idx_a] > 1:
                        clearance[idx_a] = 1
                        frontier_1.append(idx_a)
                    idx_b = idx_a + 1
                    if clearance[idx_b] > 1:
                        clearance[idx_b] = 1
                        frontier_1.append(idx_b)
                if next_row_h is not None and abs(h_a - next_row_h[x]) > 8.5:
                    if clearance[idx_a] > 1:
                        clearance[idx_a] = 1
                        frontier_1.append(idx_a)
                    idx_b = idx_a + width
                    if clearance[idx_b] > 1:
                        clearance[idx_b] = 1
                        frontier_1.append(idx_b)

        for idx in frontier_0:
            y, x = divmod(idx, width)
            for ny in range(max(0, y - 1), min(height, y + 2)):
                for nx in range(max(0, x - 1), min(width, x + 2)):
                    neighbor = ny * width + nx
                    if clearance[neighbor] > 1:
                        clearance[neighbor] = 1
                        frontier_1.append(neighbor)

        for idx in frontier_1:
            y, x = divmod(idx, width)
            for ny in range(max(0, y - 1), min(height, y + 2)):
                for nx in range(max(0, x - 1), min(width, x + 2)):
                    neighbor = ny * width + nx
                    if clearance[neighbor] == 3:
                        clearance[neighbor] = 2
        return clearance

    def cell_height_at(self, x, y):
        cx, cy = int(x), int(y)
        if 0 <= cx < self.width and 0 <= cy < self.height:
            return self.cell_height[cy][cx]
        return 0.0

    def wall_clearance(self, x, y):
        return self._wall_clearance[y * self.width + x] if 0 <= x < self.width and 0 <= y < self.height else 0

    def wall_faces_camera(self, cell, camera_ground):
        """Indica parede ou paredão adjacente no sentido da câmera, usando a geometria do .gat."""
        x, y = cell
        if self.wall_clearance(x, y) != 1:
            return False
        dx, dy = camera_ground[0] - x, camera_ground[1] - y
        scale = max(abs(dx), abs(dy))
        if scale < 0.01:
            return False
        step_x, step_y = round(dx / scale), round(dy / scale)
        nx, ny = x + step_x, y + step_y
        if self.cell_type_at(nx, ny) in (1, 5):
            return True
        return self.cell_height_at(nx, ny) < self.cell_height_at(x, y) - 8.5

    def build_screen_occluders(self, center_xy, viewport, project, radius=14):
        """Coleta projeções 2D de células elevadas e faces de paredão na vizinhança de tela."""
        px, py = int(round(center_xy[0])), int(round(center_xy[1]))
        x0 = max(0, px - radius)
        x1 = min(self.width, px + radius + 1)
        y0 = max(0, py - radius)
        y1 = min(self.height, py + radius + 1)
        if x0 >= x1 or y0 >= y1:
            return ()

        min_h = float("inf")
        max_h = float("-inf")
        cell_height = self.cell_height
        for cy in range(y0, y1):
            row_h = cell_height[cy]
            for cx in range(x0, x1):
                h = row_h[cx]
                if h < min_h:
                    min_h = h
                if h > max_h:
                    max_h = h
        if max_h - min_h <= 8.5:
            return ()

        left, top, width, height = viewport
        depth_at = getattr(project, "depth_at", None)
        occluders = []
        threshold_h = max_h - 8.5
        for cy in range(y0, y1):
            row_h = cell_height[cy]
            row_off = cy * self.width
            for cx in range(x0, x1):
                h_cell = row_h[cx]
                if h_cell >= threshold_h:
                    continue
                u_top, v_top = project(cx, cy, 0.0)
                if not (-0.1 <= u_top <= 1.1 and -0.1 <= v_top <= 1.1):
                    continue
                sx_top = left + u_top * width
                sy_top = top + v_top * height
                d_top = depth_at(cx, cy, 0.0) if depth_at is not None else 0.0
                sy_bot = sy_top
                if self._wall_clearance[row_off + cx] <= 1:
                    _, v_bot = project(cx, cy, h_cell - max_h)
                    sy_bot = max(sy_top, top + v_bot * height)
                occluders.append((h_cell, sx_top, sy_top, sy_bot, d_top))
        return tuple(occluders)

    def is_screen_occluded(self, occluders, target_cell, sx, sy, project=None):
        """Retorna True se (sx, sy) estiver coberto na tela por plataforma superior ou paredão."""
        if not occluders:
            return False
        h_alvo = self.cell_height_at(*target_cell)
        depth_at = getattr(project, "depth_at", None) if project is not None else None
        d_alvo = depth_at(*target_cell, 0.0) if depth_at is not None else None
        for h_alta, sx_top, sy_top, sy_bot, d_top in occluders:
            if h_alta >= h_alvo - 8.5:
                continue
            if d_alvo is not None and d_top >= d_alvo - 1.0:
                continue
            if abs(sx - sx_top) <= 22.0 and (sy_top - 14.0) <= sy <= (sy_bot + 14.0):
                return True
        return False

    def get_elevation(self, fx: float, fy: float) -> float:
        """Elevação 3D contínua por interpolação bilinear dos 4 cantos da célula.
        No formato .gat do Ragnarok, alturas negativas representam elevação acima de zero.
        """
        cell_x = int(fx)
        cell_y = int(fy)
        if not (0 <= cell_x < self.width and 0 <= cell_y < self.height):
            return 0.0
        offset = 14 + 20 * (cell_y * self.width + cell_x)
        sw, se, nw, ne = struct.unpack_from("<4f", self.data, offset)
        if not (math.isfinite(sw) and math.isfinite(se) and math.isfinite(nw) and math.isfinite(ne)):
            return 0.0
        u = fx - cell_x
        v = fy - cell_y
        h_bot = sw * (1.0 - u) + se * u
        h_top = nw * (1.0 - u) + ne * u
        return -(h_bot * (1.0 - v) + h_top * v)

    def height_at(self, x, y):
        return self.get_elevation(float(x), float(y))

    def get_height(self, gx: float, gy: float) -> float:
        """Retorna a altura exata do terreno .gat em (gx, gy) por interpolação bilinear."""
        return self.get_elevation(float(gx), float(gy))

    def cell_type_at(self, x, y):
        cx, cy = int(x), int(y)
        if not (0 <= cx < self.width and 0 <= cy < self.height):
            return 1  # Fora dos limites = parede
        offset = 14 + 20 * (cy * self.width + cx) + 16
        return struct.unpack_from("<I", self.data, offset)[0]

    def is_strictly_walkable(self, x, y):
        """Retorna True apenas se a célula for exatamente tipo 0 (chão caminhável, sem água/penhasco/parede)."""
        cx, cy = int(x), int(y)
        if 0 <= cx < self.width and 0 <= cy < self.height:
            offset = 14 + 20 * (cy * self.width + cx) + 16
            return struct.unpack_from("<I", self.data, offset)[0] == 0
        return False

    def is_walkable(self, x, y):
        cx, cy = int(x), int(y)
        if 0 <= cx < self.width and 0 <= cy < self.height:
            offset = 14 + 20 * (cy * self.width + cx) + 16
            # Células tipo 0 (chão caminhável) e 3 (água rasa caminhável) são transitáveis
            return self.data[offset] in (0, 3) and self.data[offset + 1] == 0
        return False

    def count_walkable_neighbors(self, x, y):
        cx, cy = int(x), int(y)
        count = 0
        for dx in (-1, 0, 1):
            for dy in (-1, 0, 1):
                if dx == 0 and dy == 0:
                    continue
                if self.is_walkable(cx + dx, cy + dy):
                    count += 1
        return count

    def is_safe_walkable(self, x, y, min_neighbors=7):
        """Verifica se a célula é caminhável e possui pelo menos min_neighbors (padrão 7 de 8) vizinhos caminháveis."""
        cx, cy = int(x), int(y)
        if not self.is_walkable(cx, cy):
            return False
        return self.count_walkable_neighbors(cx, cy) >= min_neighbors

    def find_safe_alternative_step(self, target_cell, player_cell, blocked_cells=None, min_neighbors=7, max_radius=3):
        """Busca uma célula vizinha livre a target_cell com >= min_neighbors caminháveis e dist >= 2.2 do player."""
        tx, ty = int(target_cell[0]), int(target_cell[1])
        px, py = float(player_cell[0]), float(player_cell[1])
        blocked_set = set(blocked_cells) if blocked_cells else set()

        candidates = []
        for r in range(1, max_radius + 1):
            for dx in range(-r, r + 1):
                for dy in range(-r, r + 1):
                    if max(abs(dx), abs(dy)) != r:
                        continue
                    nx, ny = tx + dx, ty + dy
                    if (nx, ny) in blocked_set:
                        continue
                    if math.hypot(nx - px, ny - py) < 2.2:
                        continue
                    if self.is_safe_walkable(nx, ny, min_neighbors=min_neighbors):
                        dist_t = math.hypot(dx, dy)
                        dist_p = math.hypot(nx - px, ny - py)
                        candidates.append((dist_t, -dist_p, (nx, ny)))
        if candidates:
            candidates.sort()
            return candidates[0][2]
        return None

    def find_nearest_walkable(self, x, y, max_radius=4, blocked_cells=None):
        cx, cy = int(x), int(y)
        blocked_set = set(blocked_cells) if blocked_cells else set()
        if self.is_walkable(cx, cy) and (cx, cy) not in blocked_set:
            return (cx, cy)
        best = None
        best_dist = 999.0
        for r in range(1, max_radius + 1):
            for dx in range(-r, r + 1):
                for dy in range(-r, r + 1):
                    if max(abs(dx), abs(dy)) != r:
                        continue
                    nx, ny = cx + dx, cy + dy
                    if self.is_walkable(nx, ny) and (nx, ny) not in blocked_set:
                        dist = math.hypot(dx, dy)
                        if dist < best_dist:
                            best_dist = dist
                            best = (nx, ny)
            if best is not None:
                return best
        return None

    def has_walkable_line(self, start, end):
        """Percorre as células cruzadas pelo segmento, incluindo as quinas."""
        x, y = map(round, start)
        end_x, end_y = map(round, end)
        dx, dy = abs(end_x - x), abs(end_y - y)
        sx, sy = (1 if x < end_x else -1), (1 if y < end_y else -1)
        ix = iy = 0
        while ix < dx or iy < dy:
            cross_x = (2 * ix + 1) * dy
            cross_y = (2 * iy + 1) * dx
            if cross_x == cross_y and not (self.is_walkable(x + sx, y) and self.is_walkable(x, y + sy)):
                return False
            if cross_x <= cross_y:
                x += sx
                ix += 1
            if cross_x >= cross_y:
                y += sy
                iy += 1
            if not self.is_walkable(x, y):
                return False
        return self.is_walkable(end_x, end_y)

    def find_path(self, start_xy, goal_xy, blocked_cells: set[tuple[int, int]] | None = None,
                  max_iterations=7000, *, penalty_cells: dict[tuple[int, int], float] | None = None,
                  cell_costs=None, goal_test=None, goal_radius=None, max_cost=None, diagonal_cost=14,
                  prefer_clearance=False):
        """Busca A* em oito direções com bloqueios, penalidades por célula e sem corte de quinas."""
        start = (int(start_xy[0]), int(start_xy[1]))
        center = tuple(map(int, goal_xy)) if goal_xy is not None else None
        goal = center if goal_test is None else None
        blocked_set = set(blocked_cells) if blocked_cells else set()

        if not self.is_walkable(*start):
            alt_start = self.find_nearest_walkable(*start, max_radius=3, blocked_cells=blocked_set)
            if alt_start is None:
                return []
            start = alt_start

        if goal is not None and (not self.is_walkable(*goal) or goal in blocked_set):
            alt_goal = self.find_nearest_walkable(*goal, max_radius=4, blocked_cells=blocked_set)
            if alt_goal is None:
                return []
            goal = alt_goal

        if start == goal:
            return [start]

        def heuristic(cell):
            if goal is not None:
                dx, dy = abs(cell[0] - goal[0]), abs(cell[1] - goal[1])
                return 10 * max(dx, dy) + (diagonal_cost - 10) * min(dx, dy)
            if center is not None and goal_radius is not None:
                dx, dy = abs(cell[0] - center[0]), abs(cell[1] - center[1])
                # Distância mínima ao quadrado que contém o anel de aproximação.
                dx, dy = max(0, dx - goal_radius), max(0, dy - goal_radius)
                return 10 * max(dx, dy) + (diagonal_cost - 10) * min(dx, dy)
            return 0

        # O custo padrão é 14 nas diagonais e 10 nas ortogonais.
        neighbors_step = [
            (1, 1, diagonal_cost), (1, -1, diagonal_cost),
            (-1, 1, diagonal_cost), (-1, -1, diagonal_cost),
            (1, 0, 10), (-1, 0, 10),
            (0, 1, 10), (0, -1, 10),
        ]

        open_heap = []
        h0 = heuristic(start)
        heapq.heappush(open_heap, (h0, h0, 0, start))
        g_score = {start: 0}
        came_from = {}
        closed_set = set()
        iterations = 0
        counter = 0

        while open_heap and iterations < max_iterations:
            _, _, _, current = heapq.heappop(open_heap)
            if current in closed_set:
                continue
            iterations += 1

            if current == goal or (goal_test is not None and current not in blocked_set and goal_test(current)):
                # Reconstrói caminho
                path = [current]
                while current in came_from:
                    current = came_from[current]
                    path.append(current)
                path.reverse()
                return path

            closed_set.add(current)

            cur_x, cur_y = current
            current_g = g_score[current]
            for dx, dy, step_cost in neighbors_step:
                nx, ny = cur_x + dx, cur_y + dy
                neighbor = (nx, ny)

                if neighbor in closed_set:
                    continue

                if not self.is_walkable(nx, ny) or neighbor in blocked_set:
                    continue

                # Prevenção de corte de quina (Corner Cutting):
                # Se o passo for diagonal, ambas as células ortogonais adjacentes DEVEM ser caminháveis.
                if dx != 0 and dy != 0:
                    adj1 = (cur_x + dx, cur_y)
                    adj2 = (cur_x, cur_y + dy)
                    if not self.is_walkable(*adj1) or adj1 in blocked_set:
                        continue
                    if not self.is_walkable(*adj2) or adj2 in blocked_set:
                        continue

                tentative_g = current_g + step_cost
                if cell_costs is not None:
                    tentative_g += cell_costs.get(neighbor, 0)
                if penalty_cells is not None:
                    tentative_g += penalty_cells.get(neighbor, 0.0)
                if tentative_g < g_score.get(neighbor, float("inf")):
                    h = heuristic(neighbor)
                    if max_cost is not None and tentative_g + h > max_cost:
                        continue
                    came_from[neighbor] = current
                    g_score[neighbor] = tentative_g
                    counter += 1
                    heapq.heappush(open_heap, (tentative_g + h, h, counter, neighbor))

        return []

    def pick_next_waypoint(self, player_xy, visited_cells=None, min_dist=12, max_dist=28, blocked_cells=None, rng=None, heatmap=None):
        """Seleciona um destino caminhável distante do jogador priorizando áreas não exploradas recentemente e regiões com maior calor de spawn."""
        px, py = int(player_xy[0]), int(player_xy[1])
        blocked_set = set(blocked_cells) if blocked_cells else set()
        recent_visited = list(visited_cells)[-60:] if visited_cells else []

        rand = rng or random.Random()
        candidates = []

        if heatmap is None and getattr(self, "name", None):
            heatmap = load_heatmap(self.name)

        # Amostra feixe de ângulos ao redor do jogador
        angles = [i * (2 * math.pi / 24) for i in range(24)]
        rand.shuffle(angles)

        for dist in range(max_dist, min_dist - 1, -3):
            for angle in angles:
                cx = int(round(px + dist * math.cos(angle)))
                cy = int(round(py + dist * math.sin(angle)))
                cand = (cx, cy)
                if cand in blocked_set:
                    continue
                if not self.is_walkable(cx, cy):
                    continue

                # Calcula score de exploração (maior distância dos visitados recentes)
                if recent_visited:
                    min_visited_dist = min(max(abs(cx - vx), abs(cy - vy)) for vx, vy in recent_visited)
                else:
                    min_visited_dist = dist

                # Heatmap score: setor (cx // 16, cy // 16)
                heatmap_score = 0.0
                if heatmap:
                    sec = (cx // 16, cy // 16)
                    heatmap_score = float(heatmap.get(sec, 0))

                score = min_visited_dist + 2.5 * heatmap_score + rand.uniform(-2.0, 2.0)
                candidates.append((score, cand))

            if len(candidates) >= 12:
                break

        if candidates:
            candidates.sort(key=lambda item: item[0], reverse=True)
            return candidates[0][1]

        # Fallback: qualquer célula caminhável no raio (sem restrição de parede)
        for r in range(min_dist, max_dist + 1, 2):
            for dx in (-r, 0, r):
                for dy in (-r, 0, r):
                    if dx == 0 and dy == 0:
                        continue
                    cand = (px + dx, py + dy)
                    if self.is_walkable(*cand) and cand not in blocked_set:
                        return cand

        return None


class Terrain:
    def __init__(self, path="D:/Jogos/Ragnarok/data.grf", local_maps_dir="./maps"):
        self.grf_path = Path(path)
        self.local_maps_dir = Path(local_maps_dir)
        self.client_data_dir = Path("D:/Jogos/Ragnarok/data")
        self.cache_dir = _get_base_dir() / ".gat_cache"
        self.archive = None
        self.aliases = {}
        self.cached_gats = {}
        self._unavailable_until = {}
        self._loading_maps = set()
        self._map_lock = Lock()
        self._extra_archives = {}
        self.name = None
        self.gat = None
        self._init_grf()

    def _init_grf(self):
        try:
            if self.grf_path.is_file():
                self.archive = PureGrfArchive(self.grf_path)
                if "data/resnametable.txt" in self.archive:
                    rows = self.archive.read("data/resnametable.txt").decode("cp949", errors="replace")
                    for row in rows.splitlines():
                        source, _, target = row.lower().partition("#")
                        target = target.split("#", 1)[0]
                        if source.endswith(".gat") and target.endswith(".gat"):
                            self.aliases[source] = target
        except Exception as exc:
            print(f"[Terrain] Aviso ao carregar GRF ({self.grf_path}): {exc}", flush=True)

    def preload_map_async(self, name):
        """Carrega e faz cache do .gat do mapa em thread background sem travar a UI."""
        if not name:
            return
        norm_name = name.lower().removesuffix(".gat").removesuffix(".rsw").removesuffix(".gnd")
        if not norm_name or norm_name in self.cached_gats or norm_name in self._loading_maps:
            return
        retry_at = self._unavailable_until.get(norm_name)
        if retry_at is not None and time.monotonic() < retry_at:
            return
        self._loading_maps.add(norm_name)

        def _worker():
            try:
                self.for_map(norm_name, blocking=True)
            finally:
                self._loading_maps.discard(norm_name)

        Thread(target=_worker, name=f"gat-preload-{norm_name}", daemon=True).start()

    def for_map(self, name, *, blocking: bool = True):
        if not name:
            return None
        norm_name = name.lower().removesuffix(".gat").removesuffix(".rsw").removesuffix(".gnd")
        cached = self.cached_gats.get(norm_name)
        if cached is not None:
            self.name, self.gat = norm_name, cached
            return cached
        if not blocking:
            self.preload_map_async(norm_name)
            return None
        with self._map_lock:
            gat = self.cached_gats.get(norm_name)
            retry_at = self._unavailable_until.get(norm_name)
            if gat is None and (retry_at is None or time.monotonic() >= retry_at):
                gat = self._load_gat(norm_name)
                if gat is None:
                    self._unavailable_until[norm_name] = time.monotonic() + 30.0
                    if retry_at is None:
                        print(f"[Terrain] .gat indisponivel para {norm_name}; usando terreno plano.", flush=True)
                else:
                    self._unavailable_until.pop(norm_name, None)
                    self.cached_gats[norm_name] = gat
            self.name, self.gat = norm_name, gat
            return gat

    def _load_gat(self, norm_name):
        key = f"{norm_name}.gat"
        raw_candidates = [key, self.aliases.get(key, key)]
        base_name = re.sub(r"(?:_[a-z]|(?<=\d)[a-z])$", "", norm_name)
        if base_name and base_name != norm_name:
            base_key = f"{base_name}.gat"
            raw_candidates.extend((base_key, self.aliases.get(base_key, base_key)))
        candidates = tuple(dict.fromkeys(raw_candidates))
        search_dirs = (
            self.cache_dir, self.local_maps_dir, Path(__file__).parent / "maps",
            self.client_data_dir, self.client_data_dir / "maps",
        )
        for cand in candidates:
            for folder in search_dirs:
                try:
                    return Gat((folder / cand).read_bytes(), name=norm_name)
                except (OSError, ValueError, struct.error):
                    continue

        gat = self._load_gat_from_archive(self.archive, candidates, norm_name)
        if gat is not None:
            return gat
        for path in self.client_data_dir.parent.glob("*.grf"):
            if path.resolve() == self.grf_path.resolve():
                continue
            archive = self._extra_archives.get(path)
            if archive is None:
                archive = self._extra_archives[path] = PureGrfArchive(path)
            gat = self._load_gat_from_archive(archive, candidates, norm_name)
            if gat is not None:
                return gat
        return None

    def _load_gat_from_archive(self, archive, candidates, norm_name):
        if archive is None:
            return None
        for cand in candidates:
            try:
                data = archive.read(f"data/{cand}")
                gat = Gat(data, name=norm_name)
            except (OSError, ValueError, struct.error, zlib.error):
                continue
            try:
                self.cache_dir.mkdir(parents=True, exist_ok=True)
                (self.cache_dir / f"{norm_name}.gat").write_bytes(data)
            except OSError:
                pass
            return gat
        return None

    def close(self):
        if self.archive is not None:
            try:
                self.archive.close()
            except Exception:
                pass
            self.archive = None


@dataclass
class MapCameraProfile:
    """Perfil óptico e cinemático nativo da câmera por mapa (extraído do cliente RO)."""
    map_name: str
    is_indoor: bool = False
    yaw_min: float = -360.0
    yaw_max: float = 360.0
    yaw_default: float = 0.0
    pitch_min: float = 25.0
    pitch_max: float = 65.0
    pitch_default: float = 50.0
    distance_min: float = 200.0
    distance_max: float = 600.0
    distance_default: float = 399.0


_INDOOR_RSW_CACHE = None
_VIEWPOINT_TABLE_CACHE = None


def _load_camera_tables(grf_path=None, data_dir=None):
    """Varre data/ e arquivos .grf para carregar e cachear indoorrswtable.txt e ViewpointTable.txt."""
    global _INDOOR_RSW_CACHE, _VIEWPOINT_TABLE_CACHE
    if _INDOOR_RSW_CACHE is not None and _VIEWPOINT_TABLE_CACHE is not None:
        return

    _INDOOR_RSW_CACHE = set()
    _VIEWPOINT_TABLE_CACHE = {}

    indoor_raw = None
    viewpoint_raw = None

    # 1. Tenta carregar arquivos locais em data_dir e caminhos do projeto
    search_dirs = [
        Path(data_dir) if data_dir else None,
        Path(__file__).parent / "data",
        Path("./data"),
    ]
    search_dirs = [d for d in search_dirs if d is not None]
    for dpath in search_dirs:
        if not dpath.is_dir():
            continue
        if indoor_raw is None:
            for cand in ("indoorrswtable.txt", "indoorrswtable", "IndoorRswTable.txt"):
                p = dpath / cand
                if p.is_file():
                    try:
                        indoor_raw = p.read_bytes()
                        break
                    except Exception:
                        pass
        if viewpoint_raw is None:
            for cand in ("ViewpointTable.txt", "viewpointtable.txt", "viewpointtable", "ViewPointTable.txt"):
                p = dpath / cand
                if p.is_file():
                    try:
                        viewpoint_raw = p.read_bytes()
                        break
                    except Exception:
                        pass

    # 2. Tenta carregar do data.grf e outros .grf
    grf_candidates = []
    if grf_path:
        grf_file = Path(grf_path)
        if grf_file.is_file():
            grf_candidates.append(grf_file)
    game_dir = Path("D:/Jogos/Ragnarok")
    if game_dir.is_dir():
        for extra in game_dir.glob("*.grf"):
            if extra.resolve() not in [c.resolve() for c in grf_candidates]:
                grf_candidates.append(extra)

    for gfile in grf_candidates:
        if indoor_raw is not None and viewpoint_raw is not None:
            break
        try:
            with PureGrfArchive(gfile) as arc:
                if indoor_raw is None:
                    for k in ("data/indoorrswtable.txt", "data\\indoorrswtable.txt", "indoorrswtable.txt"):
                        if k in arc:
                            try:
                                indoor_raw = arc.read(k)
                                break
                            except Exception:
                                pass
                if viewpoint_raw is None:
                    for k in (
                        "data/ViewpointTable.txt", "data/viewpointtable.txt",
                        "data\\ViewpointTable.txt", "data\\viewpointtable.txt",
                        "ViewpointTable.txt"
                    ):
                        if k in arc:
                            try:
                                viewpoint_raw = arc.read(k)
                                break
                            except Exception:
                                pass
        except Exception:
            pass

    # Parseia data/indoorrswtable.txt
    if indoor_raw:
        try:
            text = indoor_raw.decode("cp949", errors="replace")
            for line in text.splitlines():
                line = line.strip()
                if not line or line.startswith("//"):
                    continue
                entry = line.split("//")[0].split("#")[0].strip().lower()
                if entry:
                    clean = entry.removesuffix(".rsw").removesuffix(".gat").removesuffix(".gnd")
                    _INDOOR_RSW_CACHE.add(clean)
                    _INDOOR_RSW_CACHE.add(f"{clean}.rsw")
                    _INDOOR_RSW_CACHE.add(f"{clean}.gat")
        except Exception as exc:
            print(f"[rathena_terrain] Aviso ao processar indoorrswtable: {exc}", flush=True)

    # Parseia data/ViewpointTable.txt
    if viewpoint_raw:
        try:
            text = viewpoint_raw.decode("cp949", errors="replace")
            for line in text.splitlines():
                line = line.split("//")[0].strip()
                if not line:
                    continue
                parts = [p.strip() for p in line.split("#") if p.strip()]
                if len(parts) >= 10:
                    map_entry = parts[0].lower().removesuffix(".rsw").removesuffix(".gat").removesuffix(".gnd")
                    try:
                        range_val = float(parts[1])
                        scope_val = float(parts[2])
                        zoom_max = float(parts[3])
                        rot_from = float(parts[4])
                        rot_to = float(parts[5])
                        rot_def = float(parts[6])
                        alt_from = abs(float(parts[7]))
                        alt_to = abs(float(parts[8]))
                        alt_def = abs(float(parts[9]))
                    except ValueError:
                        continue

                    dist_default = zoom_max if zoom_max > 0 else 399.0
                    dist_min = max(200.0, range_val)
                    dist_max = max(dist_default, scope_val)

                    is_indoor = (map_entry in _INDOOR_RSW_CACHE) or (f"{map_entry}.rsw" in _INDOOR_RSW_CACHE) or ("_in" in map_entry)

                    if is_indoor and rot_from == -360.0:
                        yaw_min = 0.0
                        yaw_max = 90.0
                        yaw_default = 45.0
                    else:
                        yaw_min = rot_from
                        yaw_max = rot_to
                        yaw_default = rot_def

                    p_min = min(alt_from, alt_to) if alt_from != alt_to else alt_from
                    p_max = max(alt_from, alt_to) if alt_from != alt_to else alt_to
                    p_def = alt_def if alt_def > 0 else 50.0
                    if is_indoor and p_def == 50.0:
                        p_def = 45.0
                    if is_indoor and dist_default <= 399.0:
                        dist_default = 465.0

                    _VIEWPOINT_TABLE_CACHE[map_entry] = MapCameraProfile(
                        map_name=map_entry,
                        is_indoor=is_indoor,
                        yaw_min=yaw_min,
                        yaw_max=yaw_max,
                        yaw_default=yaw_default,
                        pitch_min=p_min,
                        pitch_max=p_max,
                        pitch_default=p_def,
                        distance_min=dist_min,
                        distance_max=dist_max,
                        distance_default=dist_default,
                    )
        except Exception as exc:
            print(f"[rathena_terrain] Aviso ao processar ViewpointTable: {exc}", flush=True)


def get_map_camera_profile(map_name: str) -> MapCameraProfile:
    """Retorna o perfil exato de câmera calibrado nativamente pelo cliente RO para o mapa."""
    _load_camera_tables()
    norm = Path(str(map_name)).name.lower()
    norm = norm.removesuffix(".gat").removesuffix(".rsw").removesuffix(".gnd")

    if _VIEWPOINT_TABLE_CACHE and norm in _VIEWPOINT_TABLE_CACHE:
        prof = _VIEWPOINT_TABLE_CACHE[norm]
        return MapCameraProfile(
            map_name=norm,
            is_indoor=prof.is_indoor,
            yaw_min=prof.yaw_min,
            yaw_max=prof.yaw_max,
            yaw_default=prof.yaw_default,
            pitch_min=prof.pitch_min,
            pitch_max=prof.pitch_max,
            pitch_default=prof.pitch_default,
            distance_min=prof.distance_min,
            distance_max=prof.distance_max,
            distance_default=prof.distance_default,
        )

    is_indoor = (
        (_INDOOR_RSW_CACHE is not None and (norm in _INDOOR_RSW_CACHE or f"{norm}.rsw" in _INDOOR_RSW_CACHE))
        or ("_in" in norm)
    )
    if is_indoor:
        return MapCameraProfile(
            map_name=norm,
            is_indoor=True,
            yaw_min=0.0,
            yaw_max=90.0,
            yaw_default=45.0,
            pitch_min=25.0,
            pitch_max=65.0,
            pitch_default=45.0,
            distance_min=200.0,
            distance_max=600.0,
            distance_default=465.0,
        )

    return MapCameraProfile(
        map_name=norm,
        is_indoor=False,
        yaw_min=-360.0,
        yaw_max=360.0,
        yaw_default=0.0,
        pitch_min=25.0,
        pitch_max=65.0,
        pitch_default=50.0,
        distance_min=200.0,
        distance_max=600.0,
        distance_default=399.0,
    )


def cell_to_world(
    fx: float,
    fy: float,
    height_fn=None,
    sprite_z: float = 0.0,
    *,
    map_size: tuple[int, int] | None = None,
    coord_mode: str = "origin0_xy_zup",
) -> tuple[float, float, float]:
    """Converte coordenada de célula (fx, fy) para espaço 3D do Ragnarok (5.0 u/célula + altura .gat)."""
    gz = float(height_fn(fx, fy)) if height_fn is not None else 0.0
    mw, mh = map_size if map_size is not None else (0, 0)
    fx_f, fy_f, sz = float(fx), float(fy), float(sprite_z)
    h_up = gz + sz
    if coord_mode == "centered_xz_yup":
        return ((fx_f - mw * 0.5 + 0.5) * CELL_SIZE, h_up, (fy_f - mh * 0.5 + 0.5) * CELL_SIZE)
    if coord_mode == "centered_xz_yup_0":
        return ((fx_f - mw * 0.5) * CELL_SIZE, h_up, (fy_f - mh * 0.5) * CELL_SIZE)
    if coord_mode == "centered_xz_ydown_0":
        return ((fx_f - mw * 0.5) * CELL_SIZE, -h_up, (fy_f - mh * 0.5) * CELL_SIZE)
    if coord_mode == "centered_x_negz_yup_0":
        return ((fx_f - mw * 0.5) * CELL_SIZE, h_up, -(fy_f - mh * 0.5) * CELL_SIZE)
    if coord_mode == "centered_x_negz_ydown_0":
        return ((fx_f - mw * 0.5) * CELL_SIZE, -h_up, -(fy_f - mh * 0.5) * CELL_SIZE)
    if coord_mode == "centered_xz_ydown":
        return ((fx_f - mw * 0.5 + 0.5) * CELL_SIZE, -h_up, (fy_f - mh * 0.5 + 0.5) * CELL_SIZE)
    if coord_mode == "centered_x_negz_yup":
        return ((fx_f - mw * 0.5 + 0.5) * CELL_SIZE, h_up, -(fy_f - mh * 0.5 + 0.5) * CELL_SIZE)
    if coord_mode == "origin0_xz_yup":
        return (fx_f * CELL_SIZE, h_up, fy_f * CELL_SIZE)
    if coord_mode == "origin0_xz_ydown":
        return (fx_f * CELL_SIZE, -h_up, fy_f * CELL_SIZE)
    if coord_mode == "origin0_x_negz_yup":
        return (fx_f * CELL_SIZE, h_up, -fy_f * CELL_SIZE)
    if coord_mode == "centered_xy_zup":
        return ((fx_f - mw * 0.5 + 0.5) * CELL_SIZE, (fy_f - mh * 0.5 + 0.5) * CELL_SIZE, h_up)
    if coord_mode == "centered_xy_zdown":
        return ((fx_f - mw * 0.5 + 0.5) * CELL_SIZE, (fy_f - mh * 0.5 + 0.5) * CELL_SIZE, -h_up)
    if coord_mode == "origin0_xy_zdown":
        return (fx_f * CELL_SIZE, fy_f * CELL_SIZE, -h_up)
    return (fx_f * CELL_SIZE, fy_f * CELL_SIZE, h_up)


def world_to_cell(
    wx: float,
    wy: float,
    wz: float,
    *,
    map_size: tuple[int, int] | None = None,
    coord_mode: str = "origin0_xy_zup",
) -> tuple[float, float]:
    """Inverso de cell_to_world: converte coordenadas 3D do Ragexe.exe para célula (.gat)."""
    mw, mh = map_size if map_size is not None else (0, 0)
    wx_f, wy_f, wz_f = float(wx), float(wy), float(wz)
    if coord_mode in ("centered_xz_yup", "centered_xz_ydown"):
        return (wx_f / CELL_SIZE + mw * 0.5 - 0.5, wz_f / CELL_SIZE + mh * 0.5 - 0.5)
    if coord_mode in ("centered_xz_yup_0", "centered_xz_ydown_0"):
        return (wx_f / CELL_SIZE + mw * 0.5, wz_f / CELL_SIZE + mh * 0.5)
    if coord_mode in ("centered_x_negz_yup_0", "centered_x_negz_ydown_0"):
        return (wx_f / CELL_SIZE + mw * 0.5, -wz_f / CELL_SIZE + mh * 0.5)
    if coord_mode == "centered_x_negz_yup":
        return (wx_f / CELL_SIZE + mw * 0.5 - 0.5, -wz_f / CELL_SIZE + mh * 0.5 - 0.5)
    if coord_mode in ("origin0_xz_yup", "origin0_xz_ydown"):
        return (wx_f / CELL_SIZE, wz_f / CELL_SIZE)
    if coord_mode == "origin0_x_negz_yup":
        return (wx_f / CELL_SIZE, -wz_f / CELL_SIZE)
    if coord_mode in ("centered_xy_zup", "centered_xy_zdown"):
        return (wx_f / CELL_SIZE + mw * 0.5 - 0.5, wy_f / CELL_SIZE + mh * 0.5 - 0.5)
    return (wx_f / CELL_SIZE, wy_f / CELL_SIZE)


def project_ro_perspective(
    wx: float,
    wy: float,
    wz: float,
    target_wx: float,
    target_wy: float,
    target_wz: float,
    yaw_deg: float,
    pitch_deg: float,
    distance: float,
    fov_y_deg: float,
    screen_w: float,
    screen_h: float,
) -> tuple[float, float]:
    """Projeção perspectiva 3D exata do Ragnarok Online com divisão por profundidade (1 / cam_z).

    Convenção de mundo:
      - wx = (gx - width * 0.5) * 5.0
      - wz = (gy - height * 0.5) * 5.0
      - wy = elevação Y-up (terreno mais alto => wy maior => sy menor / sobe na tela)
    """
    dx = float(wx) - float(target_wx)
    dy = float(wy) - float(target_wy)
    dz = float(wz) - float(target_wz)

    yaw_rad = math.radians(float(yaw_deg))
    cos_y = math.cos(yaw_rad)
    sin_y = math.sin(yaw_rad)
    pitch_rad = math.radians(float(pitch_deg))
    cos_p = math.cos(pitch_rad)
    sin_p = math.sin(pitch_rad)

    rx = dx * cos_y - dz * sin_y
    rz = dx * sin_y + dz * cos_y

    cam_x = rx
    cam_y = dy * cos_p + rz * sin_p
    cam_z = -dy * sin_p + rz * cos_p + float(distance)
    if cam_z < 1.0:
        cam_z = 1.0

    half_fov = max(1e-4, math.radians(float(fov_y_deg)) * 0.5)
    f = 1.0 / math.tan(half_fov)
    sx = (float(screen_w) * 0.5) + (cam_x / cam_z) * (float(screen_h) * 0.5) * f
    sy = (float(screen_h) * 0.5) - (cam_y / cam_z) * (float(screen_h) * 0.5) * f
    return sx, sy


@dataclass
class RagnarokProjector3D:
    """Motor de projeção 3D perspectiva fiel ao cliente Ragnarok Online.
    Escala real: 1 célula = 5.0 unidades de mundo (CELL_SIZE = 5.0).
    Óptica padrão: FOV vertical = 15.0°, pitch = 45.0°, distância padrão = 300.0.
    """
    yaw_deg: float = 0.0
    pitch_deg: float = 45.0
    distance: float = 300.0
    fov_deg: float = 15.0
    lookat_y_offset: float = 9.0

    @property
    def rotation(self):
        return self.yaw_deg

    @rotation.setter
    def rotation(self, val):
        self.yaw_deg = float(val)

    @property
    def tilt(self):
        return self.pitch_deg

    @tilt.setter
    def tilt(self, val):
        self.pitch_deg = float(val)

    @property
    def zoom(self):
        return self.distance

    @zoom.setter
    def zoom(self, val):
        self.distance = float(val)

    def pixels_per_cell(self, viewport_height: float = 1080.0) -> float:
        """Retorna a escala horizontal aproximada em pixels por célula no centro da tela."""
        focal = (float(viewport_height) * 0.5) / math.tan(math.radians(self.fov_deg * 0.5))
        return CELL_SIZE * focal / max(1.0, float(self.distance))

    def projector(self, viewport, origin, height_fn=None, *, view_proj=None,
                  eye=None, right=None, up=None, forward=None,
                  target_world=None, map_size=None, world_coord_mode="origin0_xy_zup"):
        """Retorna função de projeção 3D para um dado viewport e alvo da câmera.
        viewport: (left, top, width, height)
        origin: (cam_x, cam_y) ou (cam_x, cam_y, cam_z)
        height_fn: função (x, y) -> elevação float (ex: gat.get_elevation)
        view_proj: matriz 4x4 opcional (16 floats) lida diretamente do Ragexe.exe
        eye/right/up/forward: vetores opcionais de câmera do CRenderer do Ragexe.exe
        target_world: (tx, ty, tz) opcional lido diretamente do CView::m_lookAt
        """
        vp_x, vp_y, vp_w, vp_h = viewport
        focal = (vp_h * 0.5) / math.tan(math.radians(self.fov_deg * 0.5))

        cam_x = origin[0]
        cam_y = origin[1]
        if len(origin) >= 3:
            cam_z = origin[2]
        elif height_fn is not None:
            cam_z = height_fn(cam_x, cam_y)
        else:
            cam_z = 0.0
        mw, mh = map_size if map_size is not None else (0, 0)
        if target_world is not None and len(target_world) == 3:
            tx, ty, tz = float(target_world[0]), float(target_world[1]), float(target_world[2])
        else:
            tx = (cam_x - mw * 0.5) * CELL_SIZE
            tz = (cam_y - mh * 0.5) * CELL_SIZE
            ty = float(cam_z) + float(self.lookat_y_offset)

        yaw_rad = math.radians(self.yaw_deg)
        cos_yaw = math.cos(yaw_rad)
        sin_yaw = math.sin(yaw_rad)

        pitch_rad = math.radians(self.pitch_deg)
        cos_pitch = math.cos(pitch_rad)
        sin_pitch = math.sin(pitch_rad)

        dist = self.distance
        has_vp = False
        vp_row_major = True
        if view_proj is not None and len(view_proj) == 16 and any(abs(v) > 1e-8 for v in view_proj):
            m = view_proj
            pwx, pwy, pwz = cell_to_world(
                cam_x, cam_y, height_fn, 0.0,
                map_size=map_size, coord_mode=world_coord_mode,
            )
            best_err = float("inf")
            for row_major in (True, False):
                if row_major:
                    pcx = pwx * m[0] + pwy * m[4] + pwz * m[8] + m[12]
                    pcy = pwx * m[1] + pwy * m[5] + pwz * m[9] + m[13]
                    pcw = pwx * m[3] + pwy * m[7] + pwz * m[11] + m[15]
                else:
                    pcx = pwx * m[0] + pwy * m[1] + pwz * m[2] + m[3]
                    pcy = pwx * m[4] + pwy * m[5] + pwz * m[6] + m[7]
                    pcw = pwx * m[12] + pwy * m[13] + pwz * m[14] + m[15]
                if pcw > 1e-4:
                    err = abs(pcx / pcw) + abs(pcy / pcw)
                    if err < best_err:
                        best_err = err
                        has_vp = True
                        vp_row_major = row_major

        has_basis = (
            not has_vp
            and eye is not None and len(eye) == 3
            and right is not None and len(right) == 3
            and up is not None and len(up) == 3
            and forward is not None and len(forward) == 3
        )
        has_cview = (not has_vp and not has_basis and target_world is not None and len(target_world) == 3)

        def project_world(ewx, ewy, ewz):
            if has_vp:
                m = view_proj
                if vp_row_major:
                    cx = ewx * m[0] + ewy * m[4] + ewz * m[8] + m[12]
                    cy = ewx * m[1] + ewy * m[5] + ewz * m[9] + m[13]
                    cw = ewx * m[3] + ewy * m[7] + ewz * m[11] + m[15]
                else:
                    cx = ewx * m[0] + ewy * m[1] + ewz * m[2] + m[3]
                    cy = ewx * m[4] + ewy * m[5] + ewz * m[6] + m[7]
                    cw = ewx * m[12] + ewy * m[13] + ewz * m[14] + m[15]
                if cw > 1e-4:
                    return (cx / cw) * 0.5 + 0.5, 0.5 - (cy / cw) * 0.5

            if has_basis:
                dx = ewx - eye[0]
                dy = ewy - eye[1]
                dz = ewz - eye[2]
                cam_space_x = dx * right[0] + dy * right[1] + dz * right[2]
                cam_space_y = dx * up[0] + dy * up[1] + dz * up[2]
                depth = dx * forward[0] + dy * forward[1] + dz * forward[2]
                if depth < 1.0:
                    depth = 1.0
                u = 0.5 + (cam_space_x * focal / depth) / vp_w
                v = 0.5 - (cam_space_y * focal / depth) / vp_h
                return u, v

            sx, sy = project_ro_perspective(
                ewx, ewy, ewz,
                tx, ty, tz,
                self.yaw_deg, self.pitch_deg, dist, self.fov_deg,
                vp_w, vp_h,
            )
            return sx / vp_w, sy / vp_h

        def project(fx, fy, sprite_z=0.0):
            if has_vp or has_basis:
                ewx, ewy, ewz = cell_to_world(
                    fx, fy, height_fn, sprite_z,
                    map_size=map_size, coord_mode=world_coord_mode,
                )
            else:
                ewx = (float(fx) - mw * 0.5) * CELL_SIZE
                ewz = (float(fy) - mh * 0.5) * CELL_SIZE
                ewy = (float(height_fn(fx, fy)) if height_fn is not None else 0.0) + float(sprite_z)
            return project_world(ewx, ewy, ewz)

        def project_screen(fx, fy, sprite_z=0.0):
            u, v = project(fx, fy, sprite_z)
            return vp_x + u * vp_w, vp_y + v * vp_h

        def depth_at(fx, fy, sprite_z=0.0):
            if has_basis:
                ewx, ewy, ewz = cell_to_world(
                    fx, fy, height_fn, sprite_z,
                    map_size=map_size, coord_mode=world_coord_mode,
                )
                return (ewx - eye[0]) * forward[0] + (ewy - eye[1]) * forward[1] + (ewz - eye[2]) * forward[2]
            ewx = (float(fx) - mw * 0.5) * CELL_SIZE
            ewz = (float(fy) - mh * 0.5) * CELL_SIZE
            ewy = (float(height_fn(fx, fy)) if height_fn is not None else 0.0) + float(sprite_z)
            dx = ewx - tx
            dy = ewy - ty
            dz = ewz - tz
            rz = dx * sin_yaw + dz * cos_yaw
            return -dy * sin_pitch + rz * cos_pitch + dist

        project.project_world = project_world
        project.project_screen = project_screen
        project.depth_at = depth_at
        project.using_view_proj = has_vp or has_basis or has_cview
        project.zoom_scale = 250.0 / max(80.0, dist)
        project.camera_ground = (cam_x - sin_yaw * dist * cos_pitch / CELL_SIZE,
                                 cam_y - cos_yaw * dist * cos_pitch / CELL_SIZE)
        return project


Camera = RagnarokProjector3D


# ── Estrutura de Rotas Entre Cidades e Funcionárias Kafra ─────────────────

CITY_NAMES = {
    "prontera": "Prontera",
    "izlude": "Izlude",
    "geffen": "Geffen",
    "payon": "Payon",
    "morocc": "Morocc",
    "alberta": "Alberta",
    "aldebaran": "Aldebaran",
    "rachel": "Rachel",
    "veins": "Veins",
    "yuno": "Juno",
    "juno": "Juno",
    "comodo": "Comodo",
    "einbroch": "Einbroch",
    "lighthalzen": "Lighthalzen",
    "hugel": "Hugel",
}

# Dados de cada cidade: coordenadas de Kafras e opções de teleporte direto
CITY_KAFRA = {
    "prontera": {
        "name": "Prontera",
        "map": "prontera",
        "kafra_pos": (151, 29),  # Kafra Sul (151, 29) / Central (156, 187)
        "kafra_names": ("kafra", "funcionária kafra", "funcionaria kafra"),
        "teleports": {
            "izlude": 600,
            "geffen": 1200,
            "payon": 1200,
            "morocc": 1200,
            "alberta": 1800,
        },
    },
    "izlude": {
        "name": "Izlude",
        "map": "izlude",
        "kafra_pos": (128, 148),
        "kafra_names": ("kafra", "funcionária kafra", "funcionaria kafra"),
        "teleports": {
            "geffen": 1200,
            "payon": 1200,
            "morocc": 1200,
            "alberta": 1200,
        },
    },
    "geffen": {
        "name": "Geffen",
        "map": "geffen",
        "kafra_pos": (120, 62),
        "kafra_names": ("kafra", "funcionária kafra", "funcionaria kafra"),
        "teleports": {
            "prontera": 1200,
            "aldebaran": 1200,
            "payon": 1200,
        },
    },
    "payon": {
        "name": "Payon",
        "map": "payon",
        "kafra_pos": (160, 58),
        "kafra_names": ("kafra", "funcionária kafra", "funcionaria kafra"),
        "teleports": {
            "prontera": 1200,
            "alberta": 1200,
            "morocc": 1200,
        },
    },
    "morocc": {
        "name": "Morocc",
        "map": "morocc",
        "kafra_pos": (156, 97),
        "kafra_names": ("kafra", "funcionária kafra", "funcionaria kafra"),
        "teleports": {
            "prontera": 1200,
            "payon": 1200,
            "alberta": 1800,
            "comodo": 1800,
        },
    },
    "alberta": {
        "name": "Alberta",
        "map": "alberta",
        "kafra_pos": (113, 60),
        "kafra_names": ("kafra", "funcionária kafra", "funcionaria kafra"),
        "teleports": {
            "prontera": 1800,
            "payon": 1200,
            "morocc": 1200,
        },
    },
    "aldebaran": {
        "name": "Aldebaran",
        "map": "aldebaran",
        "kafra_pos": (143, 119),
        "kafra_names": ("kafra", "funcionária kafra", "funcionaria kafra"),
        "teleports": {
            "geffen": 1200,
            "yuno": 1200,
            "izlude": 1800,
        },
    },
    "yuno": {
        "name": "Juno",
        "map": "yuno",
        "kafra_pos": (153, 187),
        "kafra_names": ("kafra", "funcionária kafra", "funcionaria kafra"),
        "teleports": {
            "aldebaran": 1200,
        },
    },
    "comodo": {
        "name": "Comodo",
        "map": "comodo",
        "kafra_pos": (195, 150),
        "kafra_names": ("kafra", "funcionária kafra", "funcionaria kafra"),
        "teleports": {
            "morocc": 1800,
        },
    },
    "einbroch": {
        "name": "Einbroch",
        "map": "einbroch",
        "kafra_pos": (242, 205),
        "kafra_names": ("kafra", "funcionária kafra", "funcionaria kafra"),
        "teleports": {
            "einbech": 600,
        },
    },
    "lighthalzen": {
        "name": "Lighthalzen",
        "map": "lighthalzen",
        "kafra_pos": (158, 92),
        "kafra_names": ("kafra", "funcionária kafra", "funcionaria kafra"),
        "teleports": {},
    },
    "hugel": {
        "name": "Hugel",
        "map": "hugel",
        "kafra_pos": (88, 145),
        "kafra_names": ("kafra", "funcionária kafra", "funcionaria kafra"),
        "teleports": {},
    },
    "rachel": {
        "name": "Rachel",
        "map": "rachel",
        "kafra_pos": (109, 138),
        "kafra_names": ("kafra", "funcionária kafra", "funcionaria kafra"),
        "teleports": {
            "veins": 2200,
        },
    },
    "veins": {
        "name": "Veins",
        "map": "veins",
        "kafra_pos": (208, 128),
        "kafra_names": ("kafra", "funcionária kafra", "funcionaria kafra"),
        "teleports": {
            "rachel": 2200,
        },
    },
}

# Alias Juno -> yuno
CITY_KAFRA["juno"] = CITY_KAFRA["yuno"]

# Conexões por portais entre mapas adjacentes (origem, destino): (portal_x, portal_y)
MAP_PORTALS = {
    # Prontera
    ("prontera", "prt_fild08"): (282, 200),
    ("prontera", "prt_fild08_s"): (156, 21),
    ("prt_fild08", "prontera"): (170, 378),
    ("prt_fild08", "prt_fild07"): (14, 185),
    ("prt_fild07", "prt_fild08"): (385, 200),
    ("prt_fild08", "izlude"): (365, 212),
    ("izlude", "prt_fild08"): (6, 104),
    ("prontera", "prt_fild01"): (156, 360),
    ("prt_fild01", "prontera"): (170, 15),
    ("prt_fild01", "aldebaran"): (170, 375),
    ("aldebaran", "prt_fild01"): (140, 12),
    ("aldebaran", "yuno_fild01"): (140, 240),
    ("prontera", "prt_fild05"): (18, 156),
    ("prt_fild05", "prontera"): (370, 156),
    ("prt_fild05", "prt_fild06"): (15, 156),
    ("prt_fild06", "prt_fild05"): (380, 156),
    ("prt_fild06", "prontera"): (15, 156),
    ("prt_fild05", "gef_fild00"): (15, 180),
    ("gef_fild00", "prt_fild05"): (370, 180),
    ("gef_fild00", "geffen"): (15, 180),
    ("geffen", "gef_fild00"): (180, 115),
    ("geffen", "gef_fild07"): (15, 115),
    ("gef_fild07", "geffen"): (370, 185),
    ("geffen", "gef_fild04"): (119, 190),
    ("gef_fild04", "geffen"): (180, 15),
    ("geffen", "gef_fild09"): (119, 20),
    ("gef_fild09", "geffen"): (180, 380),
    ("gef_fild10", "gef_fild00"): (15, 180),

    # Morocc
    ("morocc", "moc_fild07"): (156, 290),
    ("moc_fild07", "morocc"): (156, 370),
    ("morocc", "moc_fild12"): (160, 15),
    ("moc_fild12", "morocc"): (160, 380),
    ("morocc", "moc_fild11"): (290, 145),
    ("moc_fild11", "morocc"): (15, 145),
    ("morocc", "moc_fild18"): (15, 145),
    ("moc_fild18", "morocc"): (380, 145),

    # Payon
    ("payon", "pay_fild01"): (159, 15),
    ("pay_fild01", "payon"): (159, 380),
    ("payon", "pay_fild08"): (15, 150),
    ("pay_fild08", "payon"): (370, 150),

    # Alberta
    ("alberta", "pay_fild03"): (28, 234),
    ("pay_fild03", "alberta"): (370, 234),

    # Rachel <-> Veins
    ("rachel", "ra_fild12"): (130, 20),
    ("rachel", "ra_fild01"): (130, 280),
    ("ra_fild01", "rachel"): (130, 15),
    ("ra_fild12", "rachel"): (130, 370),
    ("ra_fild12", "veins"): (150, 20),
    ("veins", "ra_fild12"): (150, 370),
    ("veins", "ve_fild07"): (216, 125),
    ("ve_fild07", "veins"): (216, 370),

    # Yuno
    ("yuno", "yuno_fild04"): (157, 18),
    ("yuno_fild04", "yuno"): (157, 380),
    ("yuno", "yuno_fild01"): (157, 340),
    ("yuno_fild01", "yuno"): (157, 15),
    ("yuno_fild01", "aldebaran"): (157, 15),

    # Comodo
    ("comodo", "cmd_fild01"): (320, 180),
    ("cmd_fild01", "comodo"): (15, 180),
    ("comodo", "cmd_fild02"): (15, 240),
    ("cmd_fild02", "comodo"): (380, 240),

    # Einbroch
    ("einbroch", "ein_fild08"): (280, 200),
    ("ein_fild08", "einbroch"): (15, 200),

    # Lighthalzen
    ("lighthalzen", "lhz_fild02"): (158, 20),
    ("lhz_fild02", "lighthalzen"): (158, 380),
    ("lighthalzen", "lhz_fild01"): (158, 300),
    ("lhz_fild01", "lighthalzen"): (158, 15),

    # Hugel
    ("hugel", "hu_fild06"): (15, 145),
    ("hu_fild06", "hugel"): (380, 145),
    ("hugel", "hu_fild05"): (150, 20),
    ("hu_fild05", "hugel"): (150, 380),

    # Calabouços / Dungeons & Conexões Expandidas
    # Payon Dungeon
    ("payon", "pay_arche"): (156, 230),
    ("pay_arche", "payon"): (35, 130),
    ("pay_arche", "pay_dun00"): (48, 137),
    ("pay_dun00", "pay_arche"): (18, 170),
    ("pay_dun00", "pay_dun01"): (20, 15),
    ("pay_dun01", "pay_dun00"): (20, 280),
    ("pay_dun01", "pay_dun02"): (280, 20),
    # Orc Dungeon
    ("gef_fild10", "orcsdun01"): (68, 340),
    ("orcsdun01", "gef_fild10"): (30, 170),
    ("orcsdun01", "orcsdun02"): (180, 25),
    # Prontera Culvert / Esgotos
    ("prt_fild05", "prt_sewb1"): (270, 210),
    ("prt_sewb1", "prt_fild05"): (130, 240),
    ("prt_sewb1", "prt_sewb2"): (18, 18),
    # Anthell / Formigueiro Infernal
    ("moc_fild18", "anthell01"): (150, 250),
    ("anthell01", "moc_fild18"): (35, 260),
    # Pyramids / Pirâmide de Morocc
    ("morocc", "moc_ruins"): (60, 290),
    ("moc_ruins", "morocc"): (160, 20),
    ("moc_ruins", "moc_pryd01"): (70, 160),
    ("moc_pryd01", "moc_ruins"): (190, 10),
    # Izlude Byalan / Submarino
    ("izlude", "iz_dun00"): (198, 214),
    ("iz_dun00", "izlude"): (20, 20),

    # ── Variantes LATAM prt_fild08a / b / c / d (canal dividido) ──
    # prt_fild08a: norte -> prontera, leste -> prt_fild08b, sul -> prt_fild08c
    ("prt_fild08a", "prontera"):    (170, 378),
    ("prontera",    "prt_fild08a"): (155, 29),
    ("prt_fild08a", "prt_fild08b"): (377, 240),
    ("prt_fild08b", "prt_fild08a"): (22,  240),
    ("prt_fild08a", "prt_fild08c"): (200, 20),
    ("prt_fild08c", "prt_fild08a"): (169, 376),
    # prt_fild08b: oeste -> prt_fild08a, sul -> prt_fild08d, leste -> izlude
    ("prt_fild08b", "prt_fild08d"): (200, 20),
    ("prt_fild08d", "prt_fild08b"): (200, 378),
    ("prt_fild08b", "izlude"):      (378, 215),
    ("izlude",      "prt_fild08b"): (35,  78),
    # prt_fild08c: norte -> prt_fild08a, leste -> prt_fild08d
    ("prt_fild08c", "prt_fild08d"): (378, 215),
    ("prt_fild08d", "prt_fild08c"): (22,  215),
    # prt_fild08d: norte -> prt_fild08b, leste -> izlude (alternativo)
    ("prt_fild08d", "izlude"):      (378, 215),
}

# ── Aprendizado Automático de Portais (learned_warps.json) ──
LEARNED_WARPS_FILE = "learned_warps.json"


def load_learned_warps() -> dict:
    """Portal memorization disabled: rely exclusively on static MAP_PORTALS and live TCP Portal #45."""
    return {}


def save_portal_trigger(map_name, cell, portal):
    """Portal memorization disabled."""
    return False


def save_learned_warp(prev_map: str, prev_x: int, prev_y: int, new_map: str):
    """Portal memorization disabled."""
    return None


def matches_city(text: str, target_city: str) -> bool:
    """Verifica correspondência entre opção de texto e cidade destino,
    normalizando acentos e variações como Morocc/Morroc, Juno/Yuno, Aldebaran/Al De Baran.
    """
    t = normalize_text(text)
    c = normalize_text(target_city)
    if not t or not c:
        return False
    if c in t or t in c:
        return True
    aliases = {
        "morocc": ["morroc", "moroc", "moroque"],
        "yuno": ["juno"],
        "juno": ["yuno"],
        "aldebaran": ["al de baran", "albaran"],
        "lighthalzen": ["lightalzen", "lhz"],
        "einbroch": ["einbech"],
    }
    for alias in aliases.get(c, []):
        if alias in t:
            return True
    return False

# Coordenadas reais dos portais de saída das 14 cidades principais
CITY_EXIT_PORTALS = {
    "prontera": [(156, 21), (282, 200), (156, 360), (18, 156)],
    "izlude": [(6, 104)],
    "geffen": [(180, 115), (15, 115), (119, 190), (119, 20)],
    "payon": [(159, 15), (15, 150)],
    "morocc": [(156, 290), (160, 15), (290, 145), (15, 145)],
    "alberta": [(28, 234), (15, 145)],
    "aldebaran": [(140, 12), (140, 240)],
    "rachel": [(130, 20), (130, 280)],
    "veins": [(150, 370), (216, 125)],
    "yuno": [(157, 18), (157, 340)],
    "comodo": [(320, 180), (15, 240)],
    "einbroch": [(280, 200)],
    "lighthalzen": [(158, 20), (158, 300)],
    "hugel": [(15, 145), (150, 20)],
}
CITY_EXIT_PORTALS["juno"] = CITY_EXIT_PORTALS["yuno"]


def find_map_route(start_map: str, dest_map: str) -> list[tuple[str, str, int, int]]:
    """Busca o menor caminho de portais entre start_map e dest_map via BFS.
    Retorna lista de passos: [(origem, destino, portal_x, portal_y), ...]
    """
    s_map = str(start_map).lower().removesuffix(".gat").removesuffix(".rsw")
    d_map = str(dest_map).lower().removesuffix(".gat").removesuffix(".rsw")
    if s_map == d_map:
        return []

    # Constrói grafo de adjacência exclusivamente com MAP_PORTALS estático
    adj: dict[str, list[tuple[str, int, int]]] = {}
    for (m_from, m_to), (px, py) in MAP_PORTALS.items():
        adj.setdefault(m_from, []).append((m_to, px, py))

    queue = [(s_map, [])]
    visited = {s_map}

    while queue:
        curr, path = queue.pop(0)
        if curr == d_map:
            return path
        for nxt, px, py in adj.get(curr, []):
            if nxt not in visited:
                visited.add(nxt)
                queue.append((nxt, path + [(curr, nxt, px, py)]))

    return []


EDEN_EXIT_MAP = "moc_para01"
EDEN_EXIT_PORTAL = (30, 10)


def plan_kafra_route(
    current_map: str,
    player_pos: tuple[float, float] | None = None,
    *,
    discovered_kafras: dict | None = None,
    kafra_locations_fn=None,
) -> dict | None:
    """Resolve via BFS o menor caminho de portais até a Kafra mais próxima.

    Retorna dict com:
      - hop_count: número de transições de mapa até a cidade com Kafra
      - next_portal: (x, y, dst_map) no mapa atual, ou None se hop_count == 0
      - target_kafra: (kx, ky) na cidade destino
      - dest_map: nome normalizado da cidade destino
      - steps: lista [(src_map, dst_map, px, py), ...]
    """
    norm_cur = str(current_map or "").strip().lower().removesuffix(".gat").removesuffix(".rsw")
    if not norm_cur:
        return None

    kafra_map_pos: dict[str, tuple[int, int]] = {}
    for city_key, info in CITY_KAFRA.items():
        m_k = str(info.get("map") or city_key).strip().lower().removesuffix(".gat").removesuffix(".rsw")
        pos = info.get("kafra_pos")
        if m_k and pos and len(pos) >= 2:
            kafra_map_pos.setdefault(m_k, (int(pos[0]), int(pos[1])))
    if isinstance(discovered_kafras, dict):
        for k_raw, row in discovered_kafras.items():
            m_k = str(k_raw or "").strip().lower().removesuffix(".gat").removesuffix(".rsw")
            if m_k and isinstance(row, dict) and row.get("x") is not None and row.get("y") is not None:
                kafra_map_pos.setdefault(m_k, (int(row["x"]), int(row["y"])))

    def _kafra_pos_for(m_name: str) -> tuple[int, int] | None:
        if m_name in kafra_map_pos:
            return kafra_map_pos[m_name]
        if kafra_locations_fn is not None:
            try:
                locs = kafra_locations_fn(m_name)
                if locs:
                    return (int(locs[0]["x"]), int(locs[0]["y"]))
            except Exception:
                pass
        return None

    direct_pos = _kafra_pos_for(norm_cur)
    if direct_pos is not None:
        return {
            "hop_count": 0,
            "next_portal": None,
            "target_kafra": direct_pos,
            "dest_map": norm_cur,
            "steps": [],
        }

    adj: dict[str, list[tuple[str, int, int]]] = {}
    for (m_from, m_to), (px, py) in MAP_PORTALS.items():
        nf = str(m_from).strip().lower().removesuffix(".gat").removesuffix(".rsw")
        nt = str(m_to).strip().lower().removesuffix(".gat").removesuffix(".rsw")
        adj.setdefault(nf, []).append((nt, int(px), int(py)))

    start_candidates = [norm_cur]
    if len(norm_cur) > 1 and norm_cur[-1] in "abcd" and norm_cur[:-1] not in start_candidates:
        if norm_cur[:-1] in adj or norm_cur[:-1] in kafra_map_pos:
            start_candidates.append(norm_cur[:-1])

    for s_key in start_candidates:
        queue: list[tuple[str, list[tuple[str, str, int, int]]]] = [(s_key, [])]
        visited = {s_key}
        best_hops: int | None = None
        tied_solutions: list[dict] = []

        while queue:
            curr, steps = queue.pop(0)
            if best_hops is not None and len(steps) > best_hops:
                break
            k_pos = _kafra_pos_for(curr)
            if k_pos is not None and steps:
                best_hops = len(steps)
                _src0, dst0, px0, py0 = steps[0]
                tied_solutions.append(
                    {
                        "hop_count": best_hops,
                        "next_portal": (int(px0), int(py0), dst0),
                        "target_kafra": k_pos,
                        "dest_map": curr,
                        "steps": steps,
                    }
                )
                continue
            for nxt, px, py in adj.get(curr, ()):
                if nxt not in visited:
                    visited.add(nxt)
                    queue.append((nxt, steps + [(curr, nxt, px, py)]))

        if tied_solutions:
            if player_pos is not None and len(tied_solutions) > 1:
                px_cur, py_cur = float(player_pos[0]), float(player_pos[1])
                tied_solutions.sort(
                    key=lambda sol: (
                        math.hypot(sol["next_portal"][0] - px_cur, sol["next_portal"][1] - py_cur),
                        0 if sol["dest_map"] == "prontera" else 1,
                    )
                )
            return tied_solutions[0]
    return None


def get_city_travel_plan(current_map: str, target_city: str):
    """Calcula a estratégia ótima de viagem entre o mapa atual e a cidade destino.
    - Se a distância por portais for <= 2 mapas: plano de caminhada via portais.
    - Se a distância for maior (ou sem rota direta a pé) e houver Kafra na cidade atual
      com teleporte direto: plano de teleporte via Kafra.
    """
    c_map = str(current_map).lower().removesuffix(".gat").removesuffix(".rsw")
    t_city = str(target_city).lower().removesuffix(".gat").removesuffix(".rsw")
    if t_city == "juno":
        t_city = "yuno"

    t_map = CITY_KAFRA.get(t_city, {}).get("map", t_city)

    if c_map == t_map:
        return {"mode": "already_there", "message": f"Já estamos em {target_city}."}

    # 1. Verifica se há rota a pé de até 2 mapas de distância
    walk_route = find_map_route(c_map, t_map)
    if walk_route and len(walk_route) <= 2:
        return {
            "mode": "walk",
            "distance_maps": len(walk_route),
            "route": walk_route,
            "target_map": t_map,
            "target_city": target_city,
        }

    # 2. Verifica se a cidade atual tem Kafra com teleporte direto para a cidade destino
    kafra_info = CITY_KAFRA.get(c_map)
    if kafra_info and t_city in kafra_info["teleports"]:
        cost = kafra_info["teleports"][t_city]
        return {
            "mode": "kafra",
            "kafra_pos": kafra_info["kafra_pos"],
            "target_city": t_city,
            "target_map": t_map,
            "cost": cost,
            "kafra_names": kafra_info.get("kafra_names", ("kafra",)),
        }

    # 3. Se houver rota a pé mesmo > 2 mapas
    if walk_route:
        return {
            "mode": "walk",
            "distance_maps": len(walk_route),
            "route": walk_route,
            "target_map": t_map,
            "target_city": target_city,
        }

    # 4. Fallback: tentar Kafra da cidade atual se existir
    if kafra_info:
        return {
            "mode": "kafra",
            "kafra_pos": kafra_info["kafra_pos"],
            "target_city": t_city,
            "target_map": t_map,
            "cost": 0,
            "kafra_names": kafra_info.get("kafra_names", ("kafra",)),
        }

    return {"mode": "unknown", "message": f"Nenhuma rota ou Kafra direta para {target_city} a partir de {current_map}."}


# ── Cidades Principais Conhecidas ──
KNOWN_CITIES = {
    "prontera", "izlude", "geffen", "payon", "morocc", "alberta",
    "aldebaran", "rachel", "veins", "yuno", "juno", "comodo",
    "einbroch", "lighthalzen", "hugel"
}


def get_adjacent_city_portal(current_map: str, player_xy: tuple[float, float], max_dist: float = 28.0, gat=None, *, blocked_cells=None, penalty_cells=None):
    """Verifica se o mapa atual tem um portal conhecido que leva diretamente a uma cidade
    e se o jogador está a <= max_dist células com caminho A* livre.
    Retorna (cidade_destino, (portal_x, portal_y)) ou None.
    """
    if not current_map:
        return None
    c_map = str(current_map).lower().removesuffix(".gat").removesuffix(".rsw").strip()
    if c_map in KNOWN_CITIES:
        return None

    px, py = player_xy
    best_candidate = None
    best_dist = 999.0

    for (m_from, m_to), (wx, wy) in MAP_PORTALS.items():
        if m_from == c_map and m_to in KNOWN_CITIES:
            dist = math.hypot(px - wx, py - wy)
            if dist <= max_dist and dist < best_dist:
                has_path = True
                if gat is not None:
                    try:
                        path = gat.find_path((int(round(px)), int(round(py))), (int(wx), int(wy)),
                                             blocked_cells=blocked_cells, penalty_cells=penalty_cells)
                        if not path or path[-1] != (int(wx), int(wy)):
                            has_path = False
                    except Exception:
                        pass
                if has_path:
                    best_dist = dist
                    best_candidate = (m_to, (wx, wy))

    return best_candidate


# ── Mapa de Calor de Spawns ──
def load_heatmap(map_name: str) -> dict[tuple[int, int], int]:
    """Carrega o mapa de calor de spawns a partir de heatmap_<mapa>.json."""
    if not map_name:
        return {}
    m = str(map_name).lower().removesuffix(".gat").removesuffix(".rsw").strip()
    candidates = [
        _get_base_dir() / "data" / "heatmaps" / f"heatmap_{m}.json",
        Path("data") / "heatmaps" / f"heatmap_{m}.json",
        Path(__file__).parent / "data" / "heatmaps" / f"heatmap_{m}.json",
        _get_base_dir() / f"heatmap_{m}.json",
        Path(f"heatmap_{m}.json"),
        Path(__file__).parent / f"heatmap_{m}.json",
    ]
    for p in candidates:
        if p.is_file():
            try:
                raw = json.loads(p.read_text(encoding="utf-8"))
                sectors = raw.get("sectors", raw)
                result = {}
                for k, v in sectors.items():
                    if "," in str(k):
                        parts = str(k).split(",")
                        result[(int(parts[0]), int(parts[1]))] = int(v)
                    elif "_" in str(k):
                        parts = str(k).split("_")
                        result[(int(parts[0]), int(parts[1]))] = int(v)
                return result
            except Exception:
                pass
    return {}


# ── Catálogo e Classificação de Itens em 3 Tiers ──
_ITEM_CATALOG_CACHE = None

VALUABLE_KEYWORDS = {
    "elunium", "oridecon", "fruto de yggdrasil", "semente de yggdrasil",
    "morango", "strawberry", "mastela", "erva branca", "erva azul",
    "white herb", "blue herb", "caixa de presente", "gift box",
    "velha caixa azul", "old blue box", "velha caixa roxa", "old purple box"
}
VALUABLE_IDS = {
    984, 985,    # Oridecon, Elunium
    607, 608,    # Fruto de Yggdrasil, Semente de Yggdrasil
    578,         # Morango
    522,         # Mastela
    509, 510,    # Erva Branca, Erva Azul
    644,         # Caixa de Presente
    603, 616,    # Velha Caixa Azul, Velha Caixa Roxa
    756, 757,    # OBB, OPB
}

TRASH_KEYWORDS = {
    "jellopy", "casca", "chitin", "felpa", "fluff", "trevo", "clover",
    "pluma", "feather", "garrafa vazia", "empty bottle", "muco pegajoso",
    "sticky mucus", "ferrão de abelha", "ferrao de abelha", "bee sting",
    "pata de inseto", "insect feeler", "pele de minhoca", "worm peeling",
    "crisálida", "crisalida", "chrysalis", "asa de inseto", "insect wing", "fly wing"
}
TRASH_IDS = {
    909,  # Jellopy
    934,  # Casca
    914,  # Felpa
    705,  # Trevo
    916,  # Pluma
    713,  # Garrafa Vazia
    938,  # Muco Pegajoso
    904,  # Ferrão de Abelha
    940,  # Pata de Inseto
    955,  # Pele de Minhoca
    942,  # Crisálida
    941,  # Asa de Inseto
}


_ITEM_CATALOG_LOCK = Lock()


def load_item_catalog(grf_path=None, lua_path=None) -> dict:
    """Carrega catálogo unificado de itens via itemInfo.lua / .lub em Python puro com fallback nos arquivos .grf."""
    global _ITEM_CATALOG_CACHE
    if _ITEM_CATALOG_CACHE is not None:
        return _ITEM_CATALOG_CACHE

    with _ITEM_CATALOG_LOCK:
        if _ITEM_CATALOG_CACHE is not None:
            return _ITEM_CATALOG_CACHE

        names = {}
        cards = set()
        equips = set()

        # 1. Tenta carregar do itemInfo.lua ou itemInfo.lub (parser Python puro, sem runtime Lua nativo)
        lua_candidates = [
            Path(lua_path) if lua_path else None,
            Path("./itemInfo.lua"),
            Path("./System/itemInfo.lua"),
            Path("./System/itemInfo.lub"),
            Path("./System/iteminfo_new.lub"),
        ]
        lua_candidates = [p for p in lua_candidates if p is not None]
        for lp in lua_candidates:
            if lp.is_file():
                try:
                    raw = lp.read_bytes()
                    if raw.startswith(b"\x1bLua"):
                        continue
                    try:
                        text = raw.decode("cp1252")
                    except UnicodeDecodeError:
                        text = raw.decode("latin-1", errors="replace")

                    cur_id = None
                    for line in text.splitlines():
                        line_s = line.strip()
                        if not line_s:
                            continue
                        if line_s.startswith("[") and "]=" in line_s.replace(" ", ""):
                            bracket_end = line_s.find("]")
                            if bracket_end != -1:
                                id_str = line_s[1:bracket_end].strip()
                                if id_str.isdigit():
                                    cur_id = int(id_str)
                            continue
                        if cur_id is None:
                            continue
                        if "identifiedDisplayName" in line_s:
                            eq_idx = line_s.find("=")
                            if eq_idx != -1:
                                val = line_s[eq_idx + 1:].strip().rstrip(",")
                                if val.startswith("[[") and val.endswith("]]"):
                                    dname = val[2:-2]
                                elif (val.startswith('"') and val.endswith('"')) or (val.startswith("'") and val.endswith("'")):
                                    dname = val[1:-1]
                                else:
                                    dname = val.strip("\"'[]")
                                dname = re.sub(
                                    r'\\(\d{1,3})',
                                    lambda m: chr(int(m.group(1))) if 1 <= int(m.group(1)) <= 255 else "",
                                    dname,
                                )
                                dname = re.sub(r'\^[0-9A-Fa-f]{6}', '', dname)
                                dname = " ".join(dname.split())
                                if dname:
                                    names[cur_id] = dname
                        elif "slotCount" in line_s:
                            eq_idx = line_s.find("=")
                            if eq_idx != -1:
                                val = line_s[eq_idx + 1:].strip().rstrip(",")
                                if val.isdigit() and int(val) > 0:
                                    equips.add(cur_id)
                        elif "ClassNum" in line_s:
                            eq_idx = line_s.find("=")
                            if eq_idx != -1:
                                val = line_s[eq_idx + 1:].strip().rstrip(",")
                                if val.isdigit() and int(val) > 0:
                                    equips.add(cur_id)
                        elif line_s.startswith("}"):
                            cur_id = None
                    if names:
                        break
                except Exception as exc:
                    print(f"[Terrain] Aviso itemInfo ({lp}): {exc}", flush=True)

        # 2. Fallback via GRF somente se itemInfo não carregou nomes
        if not names and grf_path:
            try:
                grf_p = Path(grf_path)
                if grf_p.is_file():
                    a = PureGrfArchive(grf_p)
                    for k in a.namelist():
                        kl = k.lower().replace("/", "\\")
                        if "idnum2itemdisplaynametable.txt" in kl and not kl.endswith(".txt.txt"):
                            try:
                                raw = a.read(k).decode("cp1252", errors="replace")
                                for line in raw.splitlines():
                                    parts = line.strip().split("#")
                                    if len(parts) >= 2:
                                        try:
                                            nid = int(parts[0])
                                            n = parts[1].replace("_", " ").strip()
                                            if nid not in names and n:
                                                names[nid] = n
                                        except ValueError:
                                            pass
                            except Exception:
                                pass
                        elif "cardprefixnametable.txt" in kl and not kl.endswith(".txt.txt"):
                            try:
                                raw = a.read(k).decode("cp1252", errors="replace")
                                for line in raw.splitlines():
                                    parts = line.strip().split("#")
                                    if len(parts) >= 1:
                                        try:
                                            cards.add(int(parts[0]))
                                        except ValueError:
                                            pass
                            except Exception:
                                pass
                        elif "num2cardillustnametable.txt" in kl:
                            try:
                                raw = a.read(k).decode("cp1252", errors="replace")
                                for line in raw.splitlines():
                                    parts = line.strip().split("#")
                                    if len(parts) >= 1:
                                        try:
                                            cards.add(int(parts[0]))
                                        except ValueError:
                                            pass
                            except Exception:
                                pass
                        elif "itemslotcounttable.txt" in kl:
                            try:
                                raw = a.read(k).decode("cp1252", errors="replace")
                                for line in raw.splitlines():
                                    parts = line.strip().split("#")
                                    if len(parts) >= 1:
                                        try:
                                            equips.add(int(parts[0]))
                                        except ValueError:
                                            pass
                            except Exception:
                                pass
            except Exception as exc:
                print(f"[Terrain] Aviso tabelas GRF: {exc}", flush=True)

        _ITEM_CATALOG_CACHE = {
            "names": names,
            "cards": cards,
            "equips": equips,
        }
        return _ITEM_CATALOG_CACHE


def get_item_tier(nameid: int, item_name: str = "") -> int:
    """Classifica cada nameid em 3 tiers com regra estrita de segurança:
    Tier 1 (Valiosos / Essenciais): Cartas, Equipamentos, consumíveis/minérios valiosos.
    Tier 2 (Normal / Desconhecidos — Padrão Seguro): Todo item desconhecido ou não classificado.
    Tier 3 (Lixo Pesado — Lista Estrita): Apenas itens comuns verificados de baixo valor.
    """
    cat = load_item_catalog()
    name = item_name or cat["names"].get(nameid, "")
    norm_name = name.lower().strip()

    # Tier 1: Cartas
    if (nameid in cat["cards"]) or (4001 <= nameid <= 4750) or ("carta" in norm_name) or ("card" in norm_name):
        return 1
    # Tier 1: Equipamentos
    if (nameid in cat["equips"]) or (1100 <= nameid <= 2999) or (5001 <= nameid <= 5999) or (13000 <= nameid <= 19999):
        return 1
    # Tier 1: Minérios e consumíveis valiosos
    if (nameid in VALUABLE_IDS) or any(v in norm_name for v in VALUABLE_KEYWORDS):
        return 1

    # Tier 3: Lixo Pesado Verificado (Lista Estrita)
    if (nameid in TRASH_IDS) or any(t == norm_name or norm_name.startswith(t + " ") or norm_name.endswith(" " + t) for t in TRASH_KEYWORDS):
        return 3

    # Tier 2: Padrão Seguro (Desconhecidos / Não Classificados)
    return 2


# ── Catálogo Unificado de Monstros e Busca ──
_MOB_CATALOG_CACHE = None

IMMOBILE_KEYWORDS = {
    "pupa", "polen", "pólen", "cogumelo", "erva", "planta", "hidra",
    "ovo de andre", "ovo de besouro", "ovo de pecopeco", "ovo de draco",
    "ovo de scaraba", "ovo de chifres", "ovo de galhado", "ovo de ancinho",
    "ovo de buwaya", "ovo de dragao", "ovo de dragão", "ovo de verme",
    "ovo nivel", "ovo nível", "mandragora", "mandrágora", "flora",
    "rafflesia", "nepenthes", "parasita", "drosera", "muscipular"
}

PASSIVE_KEYWORDS = {
    "poring", "drops", "lunatico", "lunático", "fabre", "chonchon", "chon chon",
    "rocker", "esporo", "spore", "salgueiro", "willow", "creamy", "horn",
    "besouro chifre", "smokie", "fumacento", "marin", "poporing", "poring noel",
    "santa poring", "picky", "condor", "sapo de rodda", "rodda frog",
    "filhote de lobo", "baby desert wolf", "yoyo", "caramelo", "koko", "coco",
    "stapo", "magmaring"
}

KNOWN_MOB_PRESETS = {
    1001: {"level": 24, "hp": 1109, "hostile": True, "immobile": False, "spawns": ["moc_fild18", "moc_fild11"], "drops": [{"item_id": 905, "item_name": "Ferrão de Escorpião", "rate": 55.0}, {"item_id": 4009, "item_name": "Carta Escorpião", "rate": 0.01}]},
    1002: {"level": 1, "hp": 50, "hostile": False, "immobile": False, "spawns": ["prt_fild08", "prt_fild01", "pay_fild04"], "drops": [{"item_id": 909, "item_name": "Jellopy", "rate": 70.0}, {"item_id": 512, "item_name": "Maçã", "rate": 10.0}, {"item_id": 4001, "item_name": "Carta Poring", "rate": 0.01}]},
    1007: {"level": 2, "hp": 63, "hostile": False, "immobile": False, "spawns": ["gef_fild00", "prt_fild08"], "drops": [{"item_id": 914, "item_name": "Felpa", "rate": 70.0}, {"item_id": 705, "item_name": "Trevo", "rate": 10.0}, {"item_id": 4002, "item_name": "Carta Fabre", "rate": 0.01}]},
    1008: {"level": 2, "hp": 425, "hostile": False, "immobile": True, "spawns": ["prt_fild08", "gef_fild00"], "drops": [{"item_id": 942, "item_name": "Crisálida", "rate": 55.0}, {"item_id": 4003, "item_name": "Carta Pupa", "rate": 0.01}]},
    1009: {"level": 6, "hp": 148, "hostile": False, "immobile": False, "spawns": ["moc_fild07", "moc_fild12"], "drops": [{"item_id": 916, "item_name": "Pluma", "rate": 60.0}, {"item_id": 713, "item_name": "Garrafa Vazia", "rate": 20.0}, {"item_id": 4012, "item_name": "Carta Condor", "rate": 0.01}]},
    1010: {"level": 8, "hp": 185, "hostile": False, "immobile": False, "spawns": ["prt_fild08", "pay_fild01"], "drops": [{"item_id": 1019, "item_name": "Tronco", "rate": 65.0}, {"item_id": 4013, "item_name": "Carta Salgueiro", "rate": 0.01}]},
    1011: {"level": 4, "hp": 109, "hostile": False, "immobile": False, "spawns": ["prt_fild08", "gef_fild00"], "drops": [{"item_id": 934, "item_name": "Casca", "rate": 70.0}, {"item_id": 601, "item_name": "Asa de Mosca", "rate": 5.0}, {"item_id": 4014, "item_name": "Carta Chonchon", "rate": 0.01}]},
    1012: {"level": 7, "hp": 133, "hostile": False, "immobile": False, "spawns": ["gef_fild00", "prt_fild08"], "drops": [{"item_id": 951, "item_name": "Escama Aquática", "rate": 55.0}, {"item_id": 4015, "item_name": "Carta Sapo de Rodda", "rate": 0.01}]},
    1013: {"level": 25, "hp": 919, "hostile": True, "immobile": False, "spawns": ["pay_fild02", "prt_fild02"], "drops": [{"item_id": 923, "item_name": "Garra de Lobo", "rate": 55.0}, {"item_id": 578, "item_name": "Morango", "rate": 6.0}, {"item_id": 4016, "item_name": "Carta Lobo", "rate": 0.01}]},
    1014: {"level": 16, "hp": 510, "hostile": False, "immobile": False, "spawns": ["pay_fild08", "prt_fild05"], "drops": [{"item_id": 907, "item_name": "Esporo de Cogumelo", "rate": 60.0}, {"item_id": 578, "item_name": "Morango", "rate": 6.0}, {"item_id": 4017, "item_name": "Carta Esporo", "rate": 0.01}]},
    1015: {"level": 15, "hp": 505, "hostile": True, "immobile": False, "spawns": ["pay_dun00"], "drops": [{"item_id": 948, "item_name": "Mandíbula Horrenda", "rate": 55.0}, {"item_id": 4018, "item_name": "Carta Zumbi", "rate": 0.01}]},
    1016: {"level": 30, "hp": 1450, "hostile": True, "immobile": False, "spawns": ["pay_dun01"], "drops": [{"item_id": 1701, "item_name": "Arco", "rate": 1.5}, {"item_id": 4019, "item_name": "Carta Esqueleto Arqueiro", "rate": 0.01}]},
    1018: {"level": 14, "hp": 530, "hostile": False, "immobile": False, "spawns": ["prt_fild05", "gef_fild00"], "drops": [{"item_id": 602, "item_name": "Asa de Borboleta", "rate": 50.0}, {"item_id": 4021, "item_name": "Carta Creamy", "rate": 0.01}]},
    1019: {"level": 19, "hp": 768, "hostile": False, "immobile": False, "spawns": ["moc_fild07", "moc_fild12"], "drops": [{"item_id": 917, "item_name": "Pena de PecoPeco", "rate": 55.0}, {"item_id": 4022, "item_name": "Carta PecoPeco", "rate": 0.01}]},
    1023: {"level": 24, "hp": 1280, "hostile": True, "immobile": False, "spawns": ["gef_fild10", "gef_fild03"], "drops": [{"item_id": 929, "item_name": "Amuleto dos Orcs", "rate": 55.0}, {"item_id": 4026, "item_name": "Carta Guerreiro Orc", "rate": 0.01}]},
    1028: {"level": 27, "hp": 1320, "hostile": True, "immobile": False, "spawns": ["pay_dun01"], "drops": [{"item_id": 932, "item_name": "Osso", "rate": 50.0}, {"item_id": 4031, "item_name": "Carta Esqueleto Soldado", "rate": 0.01}]},
    1033: {"level": 23, "hp": 1030, "hostile": True, "immobile": False, "spawns": ["pay_fild07"], "drops": [{"item_id": 1019, "item_name": "Tronco", "rate": 55.0}, {"item_id": 4036, "item_name": "Carta Salgueiro Ancião", "rate": 0.01}]},
    1049: {"level": 4, "hp": 110, "hostile": False, "immobile": False, "spawns": ["moc_fild07"], "drops": [{"item_id": 916, "item_name": "Pluma", "rate": 60.0}, {"item_id": 4052, "item_name": "Carta Picky", "rate": 0.01}]},
    1052: {"level": 8, "hp": 215, "hostile": False, "immobile": False, "spawns": ["prt_fild05", "gef_fild00"], "drops": [{"item_id": 940, "item_name": "Pata de Inseto", "rate": 60.0}, {"item_id": 4055, "item_name": "Carta Rocker", "rate": 0.01}]},
    1060: {"level": 29, "hp": 1980, "hostile": False, "immobile": False, "spawns": ["pay_fild07"], "drops": [{"item_id": 927, "item_name": "Pata de Urso", "rate": 55.0}, {"item_id": 4063, "item_name": "Carta Pé-Grande", "rate": 0.01}]},
    1063: {"level": 3, "hp": 60, "hostile": False, "immobile": False, "spawns": ["prt_fild08"], "drops": [{"item_id": 705, "item_name": "Trevo", "rate": 70.0}, {"item_id": 4066, "item_name": "Carta Lunático", "rate": 0.01}]},
    1068: {"level": 12, "hp": 380, "hostile": False, "immobile": True, "spawns": ["iz_dun00", "pay_fild08"], "drops": [{"item_id": 963, "item_name": "Tentáculo", "rate": 55.0}, {"item_id": 4071, "item_name": "Carta Hidra", "rate": 0.01}]},
    1076: {"level": 10, "hp": 280, "hostile": True, "immobile": False, "spawns": ["pay_dun00"], "drops": [{"item_id": 932, "item_name": "Osso", "rate": 55.0}, {"item_id": 4079, "item_name": "Carta Esqueleto", "rate": 0.01}]},
    1078: {"level": 1, "hp": 10, "hostile": False, "immobile": True, "spawns": ["prt_fild08"], "drops": [{"item_id": 507, "item_name": "Erva Vermelha", "rate": 70.0}]},
    1079: {"level": 1, "hp": 10, "hostile": False, "immobile": True, "spawns": ["prt_fild08"], "drops": [{"item_id": 510, "item_name": "Erva Azul", "rate": 70.0}]},
    1080: {"level": 1, "hp": 10, "hostile": False, "immobile": True, "spawns": ["prt_fild08"], "drops": [{"item_id": 511, "item_name": "Erva Verde", "rate": 70.0}]},
    1081: {"level": 1, "hp": 10, "hostile": False, "immobile": True, "spawns": ["prt_fild08"], "drops": [{"item_id": 508, "item_name": "Erva Amarela", "rate": 70.0}]},
    1082: {"level": 1, "hp": 10, "hostile": False, "immobile": True, "spawns": ["prt_fild08"], "drops": [{"item_id": 509, "item_name": "Erva Branca", "rate": 70.0}]},
    1084: {"level": 5, "hp": 15, "hostile": False, "immobile": True, "spawns": ["prt_fild08", "gef_fild00"], "drops": [{"item_id": 907, "item_name": "Esporo de Cogumelo", "rate": 70.0}]},
    1085: {"level": 5, "hp": 15, "hostile": False, "immobile": True, "spawns": ["prt_fild08", "gef_fild00"], "drops": [{"item_id": 907, "item_name": "Esporo de Cogumelo", "rate": 70.0}]},
    1097: {"level": 3, "hp": 180, "hostile": False, "immobile": True, "spawns": ["anthell01"], "drops": [{"item_id": 4100, "item_name": "Carta Ovo de Andre", "rate": 0.01}]},
    1149: {"level": 54, "hp": 5985, "hostile": True, "immobile": False, "spawns": ["moc_pryd05"], "drops": [{"item_id": 928, "item_name": "Chifre de Boi", "rate": 50.0}, {"item_id": 4152, "item_name": "Carta Minorous", "rate": 0.01}]},
    1153: {"level": 45, "hp": 3254, "hostile": True, "immobile": False, "spawns": ["gef_dun01", "orcsdun01"], "drops": [{"item_id": 947, "item_name": "Pedaço de Pele", "rate": 55.0}, {"item_id": 1301, "item_name": "Machado", "rate": 1.5}, {"item_id": 4156, "item_name": "Carta Orc Zumbi", "rate": 0.01}]},
    1163: {"level": 65, "hp": 10500, "hostile": True, "immobile": False, "spawns": ["gl_knt01", "gl_knt02"], "drops": [{"item_id": 2314, "item_name": "Cota de Malha", "rate": 1.0}, {"item_id": 4166, "item_name": "Carta Raydric", "rate": 0.01}]},
    1189: {"level": 44, "hp": 3380, "hostile": True, "immobile": False, "spawns": ["gef_dun01", "orcsdun01"], "drops": [{"item_id": 1752, "item_name": "Flecha de Aço", "rate": 30.0}, {"item_id": 4192, "item_name": "Carta Orc Arqueiro", "rate": 0.01}]},
    1273: {"level": 40, "hp": 3500, "hostile": True, "immobile": False, "spawns": ["gef_fild10"], "drops": [{"item_id": 929, "item_name": "Amuleto dos Orcs", "rate": 55.0}, {"item_id": 4276, "item_name": "Carta Senhora Orc", "rate": 0.01}]},
    1782: {"level": 69, "hp": 6800, "hostile": True, "immobile": False, "spawns": ["ra_fild12", "ra_fild01"], "drops": [{"item_id": 7160, "item_name": "Pluma de Ave", "rate": 50.0}, {"item_id": 4385, "item_name": "Carta Rowen", "rate": 0.01}]},
}


def normalize_text(text: str) -> str:
    """Remove acentos, pontuação e normaliza para minúsculas."""
    if not text:
        return ""
    nfkd = unicodedata.normalize("NFKD", str(text))
    clean = "".join(c for c in nfkd if not unicodedata.combining(c))
    return clean.lower().replace("-", " ").replace("_", " ").strip()


def get_mob_catalog(json_path="monstros-pt-br.json") -> dict:
    """Retorna índice unificado de monstros indexado por job_id e por nome normalizado,
    contendo job_id, name, level, hp, hostile, immobile, drops e spawns.
    """
    global _MOB_CATALOG_CACHE
    if _MOB_CATALOG_CACHE is not None:
        return _MOB_CATALOG_CACHE

    by_id = {}
    by_name = {}
    search_index = []

    raw_dict = {}
    candidates = [
        Path(json_path),
        _get_base_dir() / "monstros-pt-br.json",
        getattr(sys, "_MEIPASS", None) and (Path(sys._MEIPASS) / "monstros-pt-br.json"),
        Path(__file__).parent / "monstros-pt-br.json",
        Path("./monstros-pt-br.json"),
    ]
    for cand in candidates:
        if cand and cand.is_file():
            try:
                raw_dict = json.loads(cand.read_text(encoding="utf-8"))
                break
            except Exception:
                pass

    for key_str, name in raw_dict.items():
        try:
            jid = int(key_str)
        except ValueError:
            continue
        norm_name = normalize_text(name)

        if jid in KNOWN_MOB_PRESETS:
            entry = dict(KNOWN_MOB_PRESETS[jid])
            entry["job_id"] = jid
            entry["name"] = name
        else:
            is_immobile = any(k in norm_name for k in IMMOBILE_KEYWORDS)
            if is_immobile:
                is_hostile = False
            elif any(k in norm_name for k in PASSIVE_KEYWORDS):
                is_hostile = False
            else:
                is_hostile = True

            level = min(99, max(1, (jid - 1000) // 18 + 5)) if jid >= 1000 else 10
            hp = level * 110 + 60
            spawns = []
            drops = [
                {"item_id": 4000 + (jid % 750), "item_name": f"Carta {name}", "rate": 0.01},
                {"item_id": 900, "item_name": f"Pele de {name}", "rate": 50.0},
            ]
            entry = {
                "job_id": jid,
                "name": name,
                "level": level,
                "hp": hp,
                "hostile": is_hostile,
                "immobile": is_immobile,
                "drops": drops,
                "spawns": spawns,
            }

        by_id[jid] = entry
        by_name[norm_name] = entry
        search_index.append(entry)

    _MOB_CATALOG_CACHE = {
        "by_id": by_id,
        "by_name": by_name,
        "search_index": search_index,
    }
    return _MOB_CATALOG_CACHE


def search_mob_catalog(query: str, base_level: int = 1) -> list[dict]:
    """Busca inteligente aceitando tanto nome de monstro quanto nome de item/carta.
    Ordena recomendando primeiro monstros mais adequados ao base_level e maior taxa de drop.
    """
    cat = get_mob_catalog()
    q_norm = normalize_text(query)
    if not q_norm:
        return []

    results = []
    seen_jobs = set()

    for mob in cat["search_index"]:
        m_name_norm = normalize_text(mob["name"])
        matched_drop = None
        if q_norm in m_name_norm or m_name_norm in q_norm or q_norm == str(mob["job_id"]):
            matched_drop = mob["drops"][0] if mob["drops"] else None
            for d in mob["drops"]:
                if "carta" in normalize_text(d["item_name"]):
                    matched_drop = d
                    break
        else:
            for d in mob["drops"]:
                d_norm = normalize_text(d["item_name"])
                if q_norm in d_norm or d_norm in q_norm or q_norm == str(d.get("item_id", "")):
                    matched_drop = d
                    break

        if matched_drop is not None:
            if mob["job_id"] not in seen_jobs:
                seen_jobs.add(mob["job_id"])
                results.append({
                    "job_id": mob["job_id"],
                    "name": mob["name"],
                    "level": mob["level"],
                    "hp": mob["hp"],
                    "hostile": mob["hostile"],
                    "immobile": mob["immobile"],
                    "spawns": mob["spawns"],
                    "matched_drop": matched_drop,
                    "level_diff": abs(mob["level"] - base_level),
                    "drop_rate": matched_drop["rate"] if matched_drop else 0.0,
                })

    results.sort(key=lambda x: (x["level_diff"], -x["drop_rate"]))
    return results

