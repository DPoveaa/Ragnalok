# Catálogo de Pacotes TCP — Cliente Ragnarok LATAM

Extração direta a partir do binário desempacotado [`tools/unpacked/pefile.dll`](file:///d:/Daniel/Projetos%20GitHub/Ragnalok/tools/unpacked/pefile.dll) (`CGameMode::ProcessPacket` jump table em `0x005670C8` cobrindo `0x0073..0x0C46`, `CGameMode::SendMsg` em `0x00505000..0x00535000` e `0x005566BA`), cruzada com [`rathena_feed.py`](file:///d:/Daniel/Projetos%20GitHub/Ragnalok/rathena_feed.py), [`rathena-lengths.txt`](file:///d:/Daniel/Projetos%20GitHub/Ragnalok/rathena-lengths.txt), [`packet_relay.py`](file:///d:/Daniel/Projetos%20GitHub/Ragnalok/packet_relay.py) e [`packets_debug.log`](file:///d:/Daniel/Projetos%20GitHub/Ragnalok/packets_debug.log).

- **Total de opcodes catalogados:** `1001` (`823` `S->C` + `178` `C->S`) — **0 tamanhos `?` e 0 nomes genéricos `PKT_0xXXXX` restantes**
- **Tabela completa:** [`docs/latam_packets_catalog.csv`](file:///d:/Daniel/Projetos%20GitHub/Ragnalok/docs/latam_packets_catalog.csv)
- **Distribuição por categoria:** `298 Kafra & NPC/Comércio`, `270 Status & Buffs`, `175 Segurança, Players & Anti-Cheat`, `140 Loot & Inventário`, `71 Combate & Skills`, `47 Movimento & Teleporte`

---

## Oportunidades Não Implementadas de Alto Valor

### 1. Farm & Combate
| Opcode | Direção | Tam. LATAM | Nome | Por que vale implementar |
| :--- | :--- | :--- | :--- | :--- |
| `0x0AF4` | `C->S` | `11B` | `CZ_USE_SKILL_TOGROUND2` | É o opcode real de skill no solo do cliente LATAM (`0x0051E34A`, `<HHHHHB`). Substitui o legado `0x0366` (10B) para AoE/armadilhas/ground skills sem risco de rejeição. |
| `0x0985` | `S->C` | `-1` (var) | `ZC_SKILL_COOLDOWN_LIST` | Informa todos os cooldowns ativos com `remain_ms`; evita spam de skills em recarga. |
| `0x043D` | `S->C` | `8B` | `ZC_SKILL_POSTDELAY` | Informa o after-cast delay exato em ms por `skill_id`, otimizando a cadência de ataque. |
| `0x0110` | `S->C` | `14B` | `ZC_ACK_TOUSESKILL` | Retorna o motivo exato de falha (`fail@12`, `cause@13`: falta de SP, célula bloqueada, alcance) para reação imediata do bot. |
| `0x0977` | `S->C` | `14B` | `ZC_HP_INFO` | HP atual e máximo exatos do monstro (`hp@6:u32`, `max_hp@10:u32`), muito mais preciso que `0x0A36` (faixas de 5%). |
| `0x01D0` | `S->C` | `8B` | `ZC_SPIRITS` | Contagem exata de esferas espirituais/moedas (`count@6:u16`), útil para classes de combo/projétil. |

### 2. Loot, Peso & Kafra / Comércio
| Opcode | Direção | Tam. LATAM | Nome | Por que vale implementar |
| :--- | :--- | :--- | :--- | :--- |
| `0x0ADE` | `S->C` | `6B` | `ZC_OVERWEIGHT_PERCENT` | Gatilho instantâneo do servidor ao cruzar 50%/70%/90% de peso (`percent@2:u32`); dispensa polling para acionar retorno à Kafra. |
| `0x00C5` / `0x00C8` / `0x00C9` | `C->S` | `7B` / `-1` / `-1` | `CZ_ACK_SELECT_DEALTYPE` / `CZ_PC_PURCHASE_ITEMLIST` / `CZ_PC_SELL_ITEMLIST` | Permite auto-venda de loot cinza e reabastecimento automático de poções/flechas em NPCs de utilidades via TCP puro. |
| `0x0365` | `C->S` | `8B` | `CZ_MOVE_ITEM_FROM_STORE_TO_BODY` | Complementa `0x0364` para retirar consumíveis/Asas de Mosca do armazém Kafra automaticamente. |
| `0x0363` | `C->S` | `6B` | `CZ_ITEM_THROW2` | Descarte automático de itens lixo de baixo valor quando o inventário aproxima-se de 90%. |
| `0x0998` / `0x00AB` | `C->S` | `8B` / `4B` | `CZ_REQ_WEAR_EQUIP` / `CZ_REQ_TAKEOFF_EQUIP` | Troca automática de arma elemental/armadura conforme o mapa ou mob alvo. |

### 3. Detecção de Players, GMs & Segurança
| Opcode | Direção | Tam. LATAM | Nome | Por que vale implementar |
| :--- | :--- | :--- | :--- | :--- |
| `0x0097` | `S->C` | `-1` (var) | `ZC_WHISPER` | Captura PMs/whispers recebidos em tempo real (alerta imediato caso um player ou GM tente contato). |
| `0x008D` | `S->C` | `-1` (var) | `ZC_NOTIFY_CHAT` | Lê chat público ao redor do personagem para detectar interação de jogadores próximos. |
| `0x009A` | `S->C` | `-1` (var) | `ZC_BROADCAST` | Captura anúncios globais/GM (manutenção, eventos ou avisos administrativos). |
| `0x0ADF` | `S->C` | `58B` | `ZC_ACK_REQNAMEALL2` | Retorna nome, party e guilda de entidades consultadas via `0x0368` — útil para identificar tags `[GM]` e players no FoV. |
| `0x00C0` | `S->C` | `7B` | `ZC_EMOTION` | Detecta emotes de jogadores próximos no mapa. |

---

## Checklist de Builders `C->S` ([`packet_relay.py`](file:///d:/Daniel/Projetos%20GitHub/Ragnalok/packet_relay.py))

- **`send_skill_ground` (`0x0366`):** **Precisa de ajuste.** O builder atual monta `<HHHHH` (10B, `0x0366`), mas o binário LATAM (`0x0051E34A`) envia **`0x0AF4`** (`CZ_USE_SKILL_TOGROUND2`) com **11 bytes** (`<HHHHHB`: `opcode, skill_lv, skill_id, x, y, flag`).
- **Uso de item (`use_item`, `0x00A7` vs `0x0439`):** **Precisa de ajuste de opcode.** O builder atual monta `<HHI` (8B) com opcode `0x0439`, porém o binário LATAM (`0x00513D37`) usa **`0x00A7`** (`CZ_USE_ITEM`) com o mesmo layout `<HHI` de **8 bytes** (`opcode, inv_index, aid`).
- **Depósito no armazém (`store_put_item`, `0x0364`):** **OK (sem ajuste).** Monta `<HHI` (**8 bytes**: `opcode, inv_index, amount`), idêntico ao construtor nativo em `0x00518E43`.

---

## Novos Recursos Ocultos Descobertos na Triagem

A inspeção de handlers, strings (`.lub`, UI e tabelas internas) e faixas `0x02xx`–`0x0Cxx` em [`tools/unpacked/pefile.dll`](file:///d:/Daniel/Projetos%20GitHub/Ragnalok/tools/unpacked/pefile.dll) revelou subsistemas completos presentes no cliente LATAM que ainda não são explorados pelo bot:

### 1. Banco Remoto (`0x09A6`..`0x09AB`)
- **Opcodes:** `0x09AB` (`CZ_REQ_BANKING_CHECK`), `0x09A6` (`ZC_BANKING_CHECK`, 12B), `0x09A7` (`CZ_REQ_BANKING_DEPOSIT`), `0x09A8` (`ZC_ACK_BANKING_DEPOSIT`, 16B), `0x09A9` (`CZ_REQ_BANKING_WITHDRAW`), `0x09AA` (`ZC_ACK_BANKING_WITHDRAW`, 16B).
- **Vantagem prática:** Permite depositar/sacar Zeny de qualquer mapa sem precisar ir à Kafra, protegendo Zeny em contas de farm ou consolidando saldo automaticamente.

### 2. RODEX / Correio (`0x09E7`..`0x0AF0`)
- **Evidência no binário:** `basic_interface\rodexsystem\renewal\bg_rodex_lis...` e handlers `0x09E7` (`ZC_NOTIFY_UNREADMAIL`), `0x09F0`/`0x0A51`/`0x0A7D`/`0x0AF0` (`ZC_ACK_RODEX_LIST`), `0x09F2` (`ZC_ACK_RODEX_ZENY`), `0x09F4` (`ZC_ACK_RODEX_ITEM`), `0x0A05` (`ZC_ACK_ADD_ITEM_RODEX`).
- **Vantagem prática:** Transferência assíncrona de itens e Zeny entre personagens/contas sem trade presencial, além de alerta instantâneo de correio recebido.

### 3. Quests, Bounty & Progresso de Caça (`0x02B1`..`0x02B7`, `0x097A`, `0x09F8`..`0x09FA`, `0x0B0C`..`0x0B0E`)
- **Evidência no binário:** `AddRecommendedQuestInfo`, `GetOngoingQuestInfoByID`, `Files\DataInfo\QuestInfo_f`.
- **Vantagem prática:** Telemetria em tempo real de quantos monstros faltam em missões de caça/Bounty (`ZC_UPDATE_MISSION_HUNT`), permitindo encerrar o loop de farm e entregar a quest no instante exato da conclusão.

### 4. Auto-Feed de Pet & Homunculus (`0x0B22`..`0x0B25`)
- **Evidência no binário:** `AutoFeedingPetList`, `InsertPetAutoFeeding` e opcodes `0x0B23` (`CZ_PET_AUTOFEED`), `0x0B25` (`CZ_HOMUN_AUTOFEED`), além de `0x01A2` (`ZC_PROPERTY_PET`) e `0x022E` (`ZC_PROPERTY_HOMUN`).
- **Vantagem prática:** Mantém lealdade/fome de Pet e Homunculus sem precisar de rotina de clique ou timer manual.

### 5. Hotkeys / Macros no Servidor & ExMacro (`0x02B9`, `0x07D9`, `0x0A00`, `0x0B1A`, `0x0B20`, `0x0B21`, `0x0B76`)
- **Evidência no binário:** `Hotkey_V2` e `\ExMacro\no_item.bmp` em `pefile.dll`.
- **Vantagem prática:** Leitura da barra de atalhos sincronizada no servidor (`ZC_SHORTCUT_KEY_LIST_V4/V5`) para mapear automaticamente em qual slot estão poções, Asa de Mosca e skills.

### 6. Comércio Avançado: Buying Store, Catálogo de Lojas & Barter (`0x0810`..`0x083D`, `0x0AE7`, `0x0B58`)
- **Opcodes:** `0x0814` (`ZC_BUYING_STORE_ENTRY`, 86B), `0x0818` (`ZC_ACK_ITEMLIST_BUYING_STORE`), `0x0819` (`CZ_REQ_TRADE_BUYING_STORE`), `0x0836` (`ZC_SEARCH_STORE_INFO_ACK`), `0x0AE7`/`0x0B58` (`ZC_NPC_BARTER_OPEN`).
- **Vantagem prática:** Descoberta automática de preços de mercado via Catálogo de Lojas e venda direta de drops para Buying Stores de jogadores.

### 7. Equip Switch, Check-in Diário (Attendance), Conquistas & Minimapa (`0x0A9B`, `0x0B3D`, `0x0A23`, `0x0BB5`, `0x0C36`)
- **Evidência no binário:** `System\CheckAttendance.lub`, `hieveIDByTab`, `UIWindowMgr::GetWindow(0x10)` em `0x0BB5` (`0x005C5770`), `0x0C36` (`0x00578750`).
- **Vantagem prática:** Troca rápida de sets via Equip Switch (`0x0A9B`/`0x0A9D`), coleta passiva de recompensas diárias (`0x0B3D`/`0x0B6F`) e sincronização de marcadores no minimapa (`0x0BB5`, `0x0144`).

---

## Catálogo por Categoria Funcional

### Combate & Skills
| Opcode | Dir | Tam | Nome | Struct / Layout | Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `0x0437` | `C->S` | `7` | `CZ_REQUEST_ACT2` | `<HIB` (`opcode, target_gid, action`) | `USADO` |
| `0x0438` | `C->S` | `10` | `CZ_USE_SKILL2` | `<HHHI` (`opcode, lv, skill_id, target_gid`) | `USADO` |
| `0x0AF4` | `C->S` | `11` | `CZ_USE_SKILL_TOGROUND2` | `<HHHHHB` (`opcode, lv, skill_id, x, y, flag`) | `PARCIAL` |
| `0x0366` | `C->S` | `10` | `CZ_USE_SKILL_TOGROUND` | `<HHHHH` (`opcode, lv, skill_id, x, y`) | `USADO` |
| `0x0B10` | `C->S` | `10` | `CZ_USE_SKILL_2` | `<HHHI` (`opcode, lv, skill_id, target_gid`) | `NAO_USADO` |
| `0x0367` | `C->S` | `90` | `CZ_USE_SKILL_TOGROUND_WITHTALKBOX` | `<HHHHH80s` | `NAO_USADO` |
| `0x008A` | `S->C` | `29` | `ZC_NOTIFY_ACT` | `src, dst, tick, spd, dmg, div, type` | `USADO` |
| `0x02E1` | `S->C` | `33` | `ZC_NOTIFY_ACT2` | `src_id@2:u32, dst_id@6:u32, dmg@22:u32` | `USADO` |
| `0x08C8` | `S->C` | `34` | `ZC_NOTIFY_ACT3` | `src_id, dst_id, dmg32, is_sp_dmg` | `USADO` |
| `0x0110` | `S->C` | `14` | `ZC_ACK_TOUSESKILL` | `skill_id@2:u16, fail@12:u8, cause@13:u8` | `USADO` |
| `0x011A` | `S->C` | `15` | `ZC_USE_SKILL` | `skill_id, lv, dst_id, src_id, result` | `USADO` |
| `0x09CB` | `S->C` | `17` | `ZC_USE_SKILL_v2` | `skill_id, lv, dst_id, src_id, result` | `USADO` |
| `0x013E` | `S->C` | `24` | `ZC_USESKILL_ACK` | `src_id, dst_id, x, y, skill_id, cast_ms` | `USADO` |
| `0x07FB` | `S->C` | `25` | `ZC_USESKILL_ACK2` | `src_id, dst_id, x, y, skill_id, cast_ms, res` | `USADO` |
| `0x01DE` | `S->C` | `33` | `ZC_NOTIFY_SKILL2` | `skill_id, src_id, dst_id, tick, dmg32` | `USADO` |
| `0x043D` | `S->C` | `8` | `ZC_SKILL_POSTDELAY` | `skill_id@2:u16, delay_ms@4:u32` | `USADO` |
| `0x0985` | `S->C` | `-1` | `ZC_SKILL_COOLDOWN_LIST` | `var: count + {skill_id, total_ms, remain_ms}` | `USADO` |
| `0x0A36` | `S->C` | `7` | `ZC_NOTIFY_HP_INFO` | `gid@2:u32, hp_pct@6:u8` | `PARCIAL` |
| `0x0977` | `S->C` | `14` | `ZC_HP_INFO` | `gid@2:u32, hp@6:u32, max_hp@10:u32` | `USADO` |
| `0x01D0` | `S->C` | `8` | `ZC_SPIRITS` | `aid@2:u32, count@6:u16` | `PARCIAL` |
| `0x010F` | `S->C` | `-1` | `ZC_SKILLINFO_LIST` | `var: lista de skills` | `USADO` |

### Movimento & Teleporte
| Opcode | Dir | Tam | Nome | Struct / Layout | Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `0x035F` | `C->S` | `5` | `CZ_REQUEST_MOVE2` | `<H3s` (`opcode, packed_xy`) | `USADO` |
| `0x0085` | `C->S` | `5` | `CZ_REQUEST_MOVE` | `<H3s` (`opcode, packed_xy`) | `USADO` |
| `0x0086` | `S->C` | `16` | `ZC_NOTIFY_PLAYERMOVE` | `gid, 6B_move_coords, tick` | `USADO` |
| `0x0087` | `S->C` | `12` | `ZC_NOTIFY_MOVE` | `tick, 6B_move_coords` | `USADO` |
| `0x0088` | `S->C` | `10` | `ZC_STOPMOVE` | `gid, x, y` | `USADO` |
| `0x00B2` | `C->S` | `3` | `CZ_RESTART` | `<HB` (`opcode, type`) | `USADO` |
| `0x0091` | `S->C` | `22` | `ZC_NPCACK_MAPMOVE` | `map16, x, y` | `USADO` |
| `0x0AC7` | `S->C` | `156` | `ZC_NPCACK_SERVERMOVE` | `map16, x, y, ip, port, domain` | `USADO` |
| `0x0092` | `S->C` | `28` | `ZC_NPCACK_SERVERMOVE_OLD` | `map16, x, y, ip, port` | `USADO` |
| `0x0436` | `C->S` | `23` | `CZ_ENTER2` | `<HIIIIB` (`aid, gid, auth, tick, sex`) | `USADO` |
| `0x007D` | `C->S` | `2` | `CZ_NOTIFY_ACTORINIT` | `<H` | `USADO` |
| `0x0073` | `S->C` | `11` | `ZC_ACCEPT_ENTER` | `tick, 3B_pos, xSize, ySize` | `USADO` |
| `0x02EB` | `S->C` | `13` | `ZC_ACCEPT_ENTER2` | `tick, 3B_pos, xSize, ySize, font` | `USADO` |
| `0x0A18` | `S->C` | `14` | `ZC_ACCEPT_ENTER3` | `tick, 3B_pos, xSize, ySize, font, sex` | `USADO` |
| `0x011B` | `C->S` | `20` | `CZ_SELECT_WARPPOINT` | `<HH16s` (`skill_id, map16`) | `USADO` |
| `0x011C` | `S->C` | `68` | `ZC_WARPLIST` | `skill_id, 4x map16` | `USADO` |

### Loot & Inventário
| Opcode | Dir | Tam | Nome | Struct / Layout | Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `0x0362` | `C->S` | `6` | `CZ_ITEM_PICKUP2` | `<HI` (`opcode, item_gid`) | `USADO` |
| `0x0363` | `C->S` | `6` | `CZ_ITEM_THROW2` | `<HHH` (`opcode, index, count`) | `NAO_USADO` |
| `0x00A7` | `C->S` | `8` | `CZ_USE_ITEM` | `<HHI` (`opcode, inv_index, aid`) | `USADO` |
| `0x0ADD` | `S->C` | `24` | `ZC_ITEM_FALL_ENTRY5` | `gid, item_id32, type, identified, x, y` | `USADO` |
| `0x00A1` | `S->C` | `6` | `ZC_ITEM_DISAPPEAR` | `gid` | `USADO` |
| `0x0B41` | `S->C` | `70` | `ZC_ADD_ITEM_TO_INVENTORY3` | `index, amount, item_id32, result@33` | `USADO` |
| `0x00AF` | `S->C` | `6` | `ZC_ITEM_THROW_ACK` | `index, count` | `USADO` |
| `0x07FA` | `S->C` | `8` | `ZC_DELETE_ITEM_FROM_BODY` | `del_type, index, count` | `USADO` |
| `0x0B08` | `S->C` | `-1` | `ZC_INVENTORY_START` | `var: inv_type, name` | `USADO` |
| `0x0B09` | `S->C` | `-1` | `ZC_INVENTORY_ITEMLIST_NORMAL` | `var: inv_type, itens 34B` | `USADO` |
| `0x0B39` | `S->C` | `-1` | `ZC_INVENTORY_ITEMLIST_EQUIP` | `var: inv_type, equips 68B` | `USADO` |
| `0x0B0B` | `S->C` | `4` | `ZC_INVENTORY_END` | `inv_type, flag` | `USADO` |
| `0x0B18` | `S->C` | `4` | `ZC_INVENTORY_EXPANSION_INFO` | `result/size` | `USADO` |
| `0x0A0D` | `S->C` | `-1` | `ZC_EQUIPMENT_ITEMLIST5` | `var: lista de equipamentos v5` | `PARCIAL` |
| `0x0ADE` | `S->C` | `6` | `ZC_OVERWEIGHT_PERCENT` | `percent@2:u32` | `PARCIAL` |
| `0x0B22` / `0x0B23` | `Ambos` | `4` / `3` | `ZC/CZ_PET_AUTOFEED` | `<HB` | `NAO_USADO` |

### Kafra & NPC/Comércio
| Opcode | Dir | Tam | Nome | Struct / Layout | Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `0x0090` | `C->S` | `7` | `CZ_CONTACTNPC` | `<HIB` (`opcode, npc_gid, action`) | `USADO` |
| `0x00B8` | `C->S` | `7` | `CZ_CHOOSE_MENU` | `<HIB` (`opcode, npc_gid, choice`) | `USADO` |
| `0x00B9` | `C->S` | `6` | `CZ_REQ_NEXT_SCRIPT` | `<HI` (`opcode, npc_gid`) | `USADO` |
| `0x0146` | `C->S` | `6` | `CZ_CLOSE_DIALOG` | `<HI` (`opcode, npc_gid`) | `USADO` |
| `0x00B4` | `S->C` | `-1` | `ZC_SAY_DIALOG` | `var: npc_gid, text` | `USADO` |
| `0x00B5` | `S->C` | `6` | `ZC_WAIT_DIALOG` | `npc_gid` | `USADO` |
| `0x00B6` | `S->C` | `6` | `ZC_CLOSE_DIALOG` | `npc_gid` | `USADO` |
| `0x00B7` | `S->C` | `-1` | `ZC_MENU_LIST` | `var: npc_gid, options` | `USADO` |
| `0x023B` | `C->S` | `36` | `CZ_ACK_STORE_PASSWORD` | `<HH16s16s` (`type, pw1, pw2`) | `USADO` |
| `0x023A` | `S->C` | `4` | `ZC_REQ_STORE_PASSWORD` | `type` | `USADO` |
| `0x023C` | `S->C` | `6` | `ZC_RESULT_STORE_PASSWORD` | `type, result` | `USADO` |
| `0x0364` | `C->S` | `8` | `CZ_MOVE_ITEM_FROM_BODY_TO_STORE` | `<HHI` (`opcode, inv_index, amount`) | `USADO` |
| `0x0365` | `C->S` | `8` | `CZ_MOVE_ITEM_FROM_STORE_TO_BODY` | `<HHI` (`opcode, store_index, amount`) | `NAO_USADO` |
| `0x00F7` | `C->S` | `2` | `CZ_CLOSE_STORE` | `<H` | `USADO` |
| `0x00F2` | `S->C` | `6` | `ZC_NOTIFY_STOREITEM_COUNTINFO` | `count, max` | `USADO` |
| `0x00F8` | `S->C` | `2` | `ZC_CLOSE_STORE` | `opcode` | `USADO` |
| `0x00C5` | `C->S` | `7` | `CZ_ACK_SELECT_DEALTYPE` | `<HIB` (`npc_gid, type`) | `NAO_USADO` |
| `0x00C8` | `C->S` | `-1` | `CZ_PC_PURCHASE_ITEMLIST` | `var: lista de compras` | `NAO_USADO` |
| `0x00C9` | `C->S` | `-1` | `CZ_PC_SELL_ITEMLIST` | `var: lista de vendas` | `NAO_USADO` |
| `0x09A6`..`0x09AB` | `Ambos` | `12`/`16` | `ZC/CZ_BANKING_*` | `saldo, depósito e saque remoto de Zeny` | `NAO_USADO` |
| `0x09E7`..`0x0AF0` | `S->C` | `var` | `ZC_*_RODEX*` | `correio RODEX (lista, leitura, zeny, itens)` | `NAO_USADO` |
| `0x0131` | `S->C` | `86` | `ZC_STORE_ENTRY` | `aid, shop_name` | `USADO` |

### Status & Buffs
| Opcode | Dir | Tam | Nome | Struct / Layout | Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `0x00B0` | `S->C` | `8` | `ZC_PAR_CHANGE` | `var_id, value` | `USADO` |
| `0x00B1` | `S->C` | `8` | `ZC_LONGPAR_CHANGE` | `var_id, value` | `USADO` |
| `0x0ACB` | `S->C` | `12` | `ZC_LONGLONGPAR_CHANGE` | `var_id@2:u16, value@4:u64` | `PARCIAL` |
| `0x0141` | `S->C` | `14` | `ZC_COUPLESTATUS` | `type, base, bonus` | `USADO` |
| `0x0196` | `S->C` | `9` | `ZC_MSG_STATE_CHANGE` | `status_id, aid, state` | `USADO` |
| `0x043F` | `S->C` | `25` | `ZC_MSG_STATE_CHANGE2` | `status_id, aid, state, remain_ms` | `USADO` |
| `0x0983` | `S->C` | `29` | `ZC_MSG_STATE_CHANGE3` | `status_id, aid, state, total_ms, remain_ms` | `USADO` |
| `0x0119` | `S->C` | `13` | `ZC_STATE_CHANGE` | `aid, body, health, effect` | `USADO` |
| `0x0229` | `S->C` | `15` | `ZC_STATE_CHANGE2` | `aid, body, health, effect32` | `USADO` |

### Segurança, Players & Anti-Cheat
| Opcode | Dir | Tam | Nome | Struct / Layout | Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `0x0305` | `C->S` | `14` | `CZ_CLIENT_VERSION` | `versão/checksum do cliente` | `NAO_USADO` |
| `0x0360` | `C->S` | `6` | `CZ_REQUEST_TIME2` | `<HI` (`opcode, client_tick`) | `USADO` |
| `0x007F` | `S->C` | `6` | `ZC_NOTIFY_TIME` | `server_tick` | `USADO` |
| `0x0B1C` | `S->C` | `2` | `ZC_PING` | `opcode` | `USADO` |
| `0x09CF` | `S->C` | `-1` | `ZC_GAMEGUARD_REQ` | `var: payload GameGuard` | `USADO` |
| `0x09D0` | `C->S` | `-1` | `CZ_GAMEGUARD_RES` | `var: resposta GameGuard` | `USADO` |
| `0x0BC7` | `S->C` | `6` | `ZC_NOTIFY_BAN` | `reason` | `USADO` |
| `0x0080` | `S->C` | `7` | `ZC_NOTIFY_VANISH` | `gid, type` | `USADO` |
| `0x09FF` / `0x0AFF` | `S->C` | `-1` | `ZC_NOTIFY_STANDENTRY10/11` | `var: unit_type, gid, coords` | `USADO` |
| `0x09FD` / `0x0AFD` | `S->C` | `-1` | `ZC_NOTIFY_MOVEENTRY10/11` | `var: unit_type, gid, coords` | `USADO` |
| `0x09FE` / `0x0AFE` | `S->C` | `-1` | `ZC_NOTIFY_NEWENTRY10/11` | `var: unit_type, gid, coords` | `USADO` |
| `0x0368` | `C->S` | `6` | `CZ_REQNAME2` | `<HI` (`opcode, aid`) | `USADO` |
| `0x0095` | `S->C` | `30` | `ZC_ACK_REQNAME` | `aid, name24` | `USADO` |
| `0x0ADF` | `S->C` | `58` | `ZC_ACK_REQNAMEALL2` | `gid, name24, party24, guild24` | `USADO` |
| `0x0B05` | `S->C` | `63` | `ZC_ACK_REQNAMEALL` | `info estendida de entidade` | `PARCIAL` |
| `0x00F3` | `C->S` | `-1` | `CZ_GLOBAL_CHAT` | `var: 'Name : msg'` | `PARCIAL` |
| `0x008D` | `S->C` | `-1` | `ZC_NOTIFY_CHAT` | `var: gid, msg` | `NAO_USADO` |
| `0x0097` | `S->C` | `-1` | `ZC_WHISPER` | `var: sender24, msg` | `NAO_USADO` |
| `0x009A` | `S->C` | `-1` | `ZC_BROADCAST` | `var: msg` | `NAO_USADO` |
| `0x00C0` | `S->C` | `7` | `ZC_EMOTION` | `aid, type` | `USADO` |
