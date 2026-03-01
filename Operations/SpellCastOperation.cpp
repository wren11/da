#include "pch.h"
#include "Operations/SpellCastOperation.h"
#include "Operations/PacketOperation.h"

namespace DarkAges {
    namespace Operations {

        SpellCastOperation::SpellCastOperation(Core::IMemoryManager& memory, uint8_t slot, DWORD target)
            : OperationBase(memory), spell_slot_(slot), target_serial_(target) {
        }

        bool SpellCastOperation::Execute() {
            // Dark Ages spell cast packet: opcode 0x0D
            // Format: [0x0D][spell_slot][target_serial (4 bytes BE)]
            std::vector<BYTE> payload;
            payload.push_back(0x0D);
            payload.push_back(spell_slot_);
            if (target_serial_ != 0) {
                payload.push_back(static_cast<BYTE>((target_serial_ >> 24) & 0xFF));
                payload.push_back(static_cast<BYTE>((target_serial_ >> 16) & 0xFF));
                payload.push_back(static_cast<BYTE>((target_serial_ >> 8) & 0xFF));
                payload.push_back(static_cast<BYTE>(target_serial_ & 0xFF));
            }
            PacketOperation op(memory_manager_, payload);
            return op.Execute();
        }
    }
}
