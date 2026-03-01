#include "pch.h"
#include "Operations/UseItemOperation.h"
#include "Operations/PacketOperation.h"

namespace DarkAges {
    namespace Operations {

        UseItemOperation::UseItemOperation(Core::IMemoryManager& memory, uint8_t slot)
            : OperationBase(memory), inventory_slot_(slot) {
        }

        bool UseItemOperation::Execute() {
            // Dark Ages use item packet: opcode 0x1C
            // Format: [0x1C][inventory_slot]
            std::vector<BYTE> payload;
            payload.push_back(0x1C);
            payload.push_back(inventory_slot_);
            PacketOperation op(memory_manager_, payload);
            return op.Execute();
        }
    }
}
