#pragma once
#include "pch.h"

namespace DarkAges {
    namespace Operations {
        struct GameConstants {
            static constexpr DWORD INTERVAL_WALK_MS = 750;
            static constexpr DWORD INTERVAL_SEND_MS = 250;
            static constexpr DWORD THREAD_TIMEOUT_MS = 2000;

            // Combat intervals
            static constexpr DWORD INTERVAL_ATTACK_MS = 800;
            static constexpr DWORD INTERVAL_SPELL_MS = 1500;
            static constexpr DWORD INTERVAL_SKILL_MS = 1200;
            static constexpr DWORD INTERVAL_HEAL_MS = 1000;
            static constexpr DWORD INTERVAL_BUFF_MS = 2000;
            static constexpr DWORD INTERVAL_LOOT_MS = 500;

            // Heal thresholds
            static constexpr float HP_HEAL_THRESHOLD = 70.0f;
            static constexpr float HP_CRITICAL_THRESHOLD = 30.0f;
            static constexpr float MP_BUFF_MIN_THRESHOLD = 20.0f;

            // Combat ranges
            static constexpr double ENGAGE_RANGE = 12.0;
            static constexpr double LOOT_RANGE = 2.0;

            // Directions
            static constexpr uint8_t DIR_NORTH = 0;
            static constexpr uint8_t DIR_EAST = 1;
            static constexpr uint8_t DIR_SOUTH = 2;
            static constexpr uint8_t DIR_WEST = 3;

            // Packet opcodes (client -> server)
            static constexpr BYTE OPCODE_WALK = 0x06;
            static constexpr BYTE OPCODE_PICKUP = 0x07;
            static constexpr BYTE OPCODE_SPELL_CAST = 0x0D;
            static constexpr BYTE OPCODE_SAY = 0x0E;
            static constexpr BYTE OPCODE_USE_SKILL = 0x0F;
            static constexpr BYTE OPCODE_TURN = 0x11;
            static constexpr BYTE OPCODE_ATTACK = 0x13;
            static constexpr BYTE OPCODE_WHISPER_SEND = 0x19;
            static constexpr BYTE OPCODE_USE_ITEM = 0x1C;
            static constexpr BYTE OPCODE_REFRESH = 0x38;

            // Packet opcodes (server -> client)
            static constexpr BYTE OPCODE_RECV_STATS = 0x08;
            static constexpr BYTE OPCODE_RECV_WALK = 0x0C;
            static constexpr BYTE OPCODE_RECV_ENTITY_SPAWN = 0x07;
            static constexpr BYTE OPCODE_RECV_ENTITY_REMOVE = 0x0E;
            static constexpr BYTE OPCODE_RECV_WHISPER = 0x0A;
            static constexpr BYTE OPCODE_RECV_PLAYER_ID = 0x33;
            static constexpr BYTE OPCODE_RECV_WORLD_LIST = 0x36;
            static constexpr BYTE OPCODE_RECV_POSITION = 0x04;
            static constexpr BYTE OPCODE_RECV_HP_BAR = 0x13;
            static constexpr BYTE OPCODE_RECV_ENTITY_ANIM = 0x1A;
        };
    }
}

