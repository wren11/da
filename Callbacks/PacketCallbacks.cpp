#include "pch.h"
#include "Callbacks/PacketCallbacks.h"
#include "Operations/ParseWorldUserListOperation.h"
#include "Operations/GameConstants.h"
#include "Memory/MemoryManager.h"

static PacketCallbackContext g_callback_ctx = {};

void InitializePacketCallbacks(const PacketCallbackContext& ctx) {
    g_callback_ctx = ctx;
}

void CleanupPacketCallbacks() {
    g_callback_ctx = {};
}

// Parse incoming stats update (opcode 0x08)
static void HandleStatsPacket(const BYTE* pkt, DWORD len) {
    if (!g_callback_ctx.player_state || len < 17) return;

    // Stats packet format (approximate):
    // [0x08][flags][stat_type]...
    // Common stat update format:
    // [0x08][0x00][hp_hi][hp_lo][max_hp_hi][max_hp_lo]
    //       [mp_hi][mp_lo][max_mp_hi][max_mp_lo]...
    uint8_t stat_type = pkt[1];

    if (stat_type == 0x00 && len >= 9) {
        // Full stats update
        uint32_t hp = (static_cast<uint32_t>(pkt[1]) << 8) | pkt[2];
        uint32_t max_hp = (static_cast<uint32_t>(pkt[3]) << 8) | pkt[4];
        uint32_t mp = (static_cast<uint32_t>(pkt[5]) << 8) | pkt[6];
        uint32_t max_mp = (static_cast<uint32_t>(pkt[7]) << 8) | pkt[8];
        g_callback_ctx.player_state->UpdateStats(hp, max_hp, mp, max_mp);
    }
}

// Parse position update (opcode 0x04)
static void HandlePositionPacket(const BYTE* pkt, DWORD len) {
    if (!g_callback_ctx.player_state || len < 5) return;

    // Position packet: [0x04][x_hi][x_lo][y_hi][y_lo]
    uint16_t x = (static_cast<uint16_t>(pkt[1]) << 8) | pkt[2];
    uint16_t y = (static_cast<uint16_t>(pkt[3]) << 8) | pkt[4];
    g_callback_ctx.player_state->UpdatePosition(x, y);
}

// Parse entity spawn/update (opcode 0x07)
static void HandleEntitySpawnPacket(const BYTE* pkt, DWORD len) {
    if (!g_callback_ctx.entity_tracker || len < 11) return;

    // Entity visible packet format:
    // [0x07][x_hi][x_lo][y_hi][y_lo][serial (4 bytes)][sprite_hi][sprite_lo]...
    uint16_t x = (static_cast<uint16_t>(pkt[1]) << 8) | pkt[2];
    uint16_t y = (static_cast<uint16_t>(pkt[3]) << 8) | pkt[4];
    DWORD serial = (static_cast<DWORD>(pkt[5]) << 24) |
                   (static_cast<DWORD>(pkt[6]) << 16) |
                   (static_cast<DWORD>(pkt[7]) << 8) |
                   static_cast<DWORD>(pkt[8]);
    uint16_t sprite = 0;
    if (len >= 11) {
        sprite = (static_cast<uint16_t>(pkt[9]) << 8) | pkt[10];
    }

    DarkAges::State::Entity entity;
    entity.serial_id = serial;
    entity.position.x = x;
    entity.position.y = y;
    entity.sprite = sprite;
    entity.is_alive = true;

    // Heuristic: sprites < 0x4000 are typically monsters, >= 0x4000 are players
    // This depends on the game's sprite table and may need adjustment
    if (sprite > 0 && sprite < 0x4000) {
        entity.type = DarkAges::State::EntityType::Monster;
    }
    else if (sprite >= 0x4000) {
        entity.type = DarkAges::State::EntityType::Player;
    }

    g_callback_ctx.entity_tracker->AddOrUpdate(serial, entity);
}

// Parse entity remove (opcode 0x0E)
static void HandleEntityRemovePacket(const BYTE* pkt, DWORD len) {
    if (!g_callback_ctx.entity_tracker || len < 5) return;

    DWORD serial = (static_cast<DWORD>(pkt[1]) << 24) |
                   (static_cast<DWORD>(pkt[2]) << 16) |
                   (static_cast<DWORD>(pkt[3]) << 8) |
                   static_cast<DWORD>(pkt[4]);

    g_callback_ctx.entity_tracker->Remove(serial);
}

// Parse entity walk/move (opcode 0x0C)
static void HandleEntityWalkPacket(const BYTE* pkt, DWORD len) {
    if (!g_callback_ctx.entity_tracker || len < 7) return;

    // Walk packet: [0x0C][serial (4 bytes)][x_hi][x_lo][y_hi][y_lo][direction]
    DWORD serial = (static_cast<DWORD>(pkt[1]) << 24) |
                   (static_cast<DWORD>(pkt[2]) << 16) |
                   (static_cast<DWORD>(pkt[3]) << 8) |
                   static_cast<DWORD>(pkt[4]);
    if (len >= 9) {
        uint16_t x = (static_cast<uint16_t>(pkt[5]) << 8) | pkt[6];
        uint16_t y = (static_cast<uint16_t>(pkt[7]) << 8) | pkt[8];
        g_callback_ctx.entity_tracker->UpdatePosition(serial, x, y);
    }
}

// Parse incoming whisper (opcode 0x0A)
static void HandleWhisperPacket(const BYTE* pkt, DWORD len) {
    if (len < 4) return;

    // Whisper receive format: [0x0A][type][name_len][name][msg_len][message]
    size_t offset = 1;
    uint8_t type = pkt[offset++];

    if (offset >= len) return;
    uint8_t name_len = pkt[offset++];
    if (offset + name_len > len) return;
    std::string sender((char*)&pkt[offset], name_len);
    offset += name_len;

    if (offset >= len) return;
    uint8_t msg_len = pkt[offset++];
    if (offset + msg_len > len) return;
    std::string message((char*)&pkt[offset], msg_len);

    bool should_silence = (g_callback_ctx.silent_mode && g_callback_ctx.silent_mode->load());
    if (!should_silence) {
        printf("[WHISPER] %s: %s\n", sender.c_str(), message.c_str());
    }

    // Forward to chat command handler if set
    if (g_callback_ctx.whisper_handler) {
        g_callback_ctx.whisper_handler(sender, message);
    }
}

// Parse HP bar update (opcode 0x13) - entity took damage
static void HandleHPBarPacket(const BYTE* pkt, DWORD len) {
    if (!g_callback_ctx.entity_tracker || len < 7) return;

    // HP bar: [0x13][serial (4 bytes)][sound][hp_percent]
    DWORD serial = (static_cast<DWORD>(pkt[1]) << 24) |
                   (static_cast<DWORD>(pkt[2]) << 16) |
                   (static_cast<DWORD>(pkt[3]) << 8) |
                   static_cast<DWORD>(pkt[4]);
    if (len >= 7) {
        uint8_t hp_pct = pkt[6];
        if (hp_pct == 0) {
            g_callback_ctx.entity_tracker->MarkDead(serial);
        }
    }
}

void HandleSendPacket(const BYTE* pkt, DWORD len) {
    if (!pkt || len == 0) return;
    bool should_silence = (g_callback_ctx.silent_mode && g_callback_ctx.silent_mode->load());
    if (!should_silence) {
        printf("[OUT] PKT: ");
        for (DWORD i = 0; i < (len < 16 ? len : 16); ++i) printf("%02X ", pkt[i]);
        if (len > 16) printf("... (%u)", len);
        printf("\n");
    }
    if (g_callback_ctx.send_buffer && g_callback_ctx.send_buffer_write) {
        g_callback_ctx.send_buffer_write(g_callback_ctx.send_buffer, pkt, len);
    }
}

void HandleRecvPacket(const BYTE* pkt, DWORD len) {
    if (!pkt || len == 0) return;
    bool should_silence = (g_callback_ctx.silent_mode && g_callback_ctx.silent_mode->load());
    if (!should_silence) {
        printf("[IN ] PKT: ");
        for (DWORD i = 0; i < (len < 16 ? len : 16); ++i) printf("%02X ", pkt[i]);
        if (len > 16) printf("... (%u)", len);
        printf("\n");
    }

    // Dispatch based on opcode
    BYTE opcode = pkt[0];

    switch (opcode) {
    case 0x04: // Position update
        HandlePositionPacket(pkt, len);
        break;

    case 0x07: // Entity spawn/visible
        HandleEntitySpawnPacket(pkt, len);
        break;

    case 0x08: // Stats update
        HandleStatsPacket(pkt, len);
        break;

    case 0x0A: // Whisper received
        HandleWhisperPacket(pkt, len);
        break;

    case 0x0C: // Entity walk
        HandleEntityWalkPacket(pkt, len);
        break;

    case 0x0E: // Entity remove
        HandleEntityRemovePacket(pkt, len);
        break;

    case 0x13: // HP bar update (entity took damage / died)
        HandleHPBarPacket(pkt, len);
        break;

    case 0x33: // Player serial ID
        if (len >= 11 && g_callback_ctx.serial_id && g_callback_ctx.player_name) {
            DWORD serial = *(DWORD*)&pkt[7];
            for (size_t i = 11; i < len - 1; ++i) {
                if (pkt[i] > 0 && pkt[i] <= 20) {
                    DWORD nlen = pkt[i];
                    if (i + 1 + nlen <= len) {
                        std::string name((char*)&pkt[i + 1], nlen);
                        if (_stricmp(name.c_str(), g_callback_ctx.player_name->c_str()) == 0) {
                            g_callback_ctx.serial_id->store(serial);
                            if (g_callback_ctx.player_state) {
                                g_callback_ctx.player_state->SetSerialId(serial);
                                g_callback_ctx.player_state->SetPlayerName(name);
                            }
                            printf("[ID ] TARGET_ACQUIRED: %s [0x%08X]\n", name.c_str(), serial);
                        }
                        break;
                    }
                }
            }
        }
        break;

    case 0x36: // World user list
    {
        DarkAges::Memory::MemoryManager mm(GetCurrentProcess());
        DarkAges::Operations::ParseWorldUserListOperation op(mm, (uintptr_t)pkt);
        if (op.Execute()) {
            printf("[IN ] WORLD_LIST: WorldCount=%u, UserCount=%u\n", op.GetWorldCount(), op.GetUserCount());
            const auto& users = op.GetUsers();
            for (const auto& user : users) {
                printf("[IN ]   User: %s (Title: %s, Class: %d, Color: %d, Status: %d)\n",
                    user.name.c_str(), user.title.c_str(), user.characterClass, user.color, user.status);
            }
        }
        else {
            printf("[IN ] WORLD_LIST: Failed to parse packet\n");
        }
        break;
    }
    default:
        break;
    }

    if (g_callback_ctx.recv_buffer && g_callback_ctx.recv_buffer_write) {
        g_callback_ctx.recv_buffer_write(g_callback_ctx.recv_buffer, pkt, len);
    }
}

extern "C" {
    void __stdcall SendPacketCallback(const BYTE* pkt, DWORD len) {
        if (!g_callback_ctx.callback_lock) {
            HandleSendPacket(pkt, len);
            return;
        }
        std::lock_guard<std::mutex> lock(*g_callback_ctx.callback_lock);
        HandleSendPacket(pkt, len);
    }

    void __stdcall RecvPacketCallback(const BYTE* pkt, DWORD len) {
        if (!g_callback_ctx.callback_lock) {
            HandleRecvPacket(pkt, len);
            return;
        }
        std::lock_guard<std::mutex> lock(*g_callback_ctx.callback_lock);
        HandleRecvPacket(pkt, len);
    }
}
