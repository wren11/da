#include "pch.h"
#include "Operations/PickupItemOperation.h"
#include "Operations/PacketOperation.h"

namespace DarkAges {
    namespace Operations {

        PickupItemOperation::PickupItemOperation(Core::IMemoryManager& memory, uint8_t ground_slot)
            : OperationBase(memory), slot_(ground_slot) {
        }

        bool PickupItemOperation::Execute() {
            // Dark Ages pickup item packet: opcode 0x07
            // Format: [0x07][ground_slot]
            std::vector<BYTE> payload;
            payload.push_back(0x07);
            payload.push_back(slot_);
            PacketOperation op(memory_manager_, payload);
            return op.Execute();
        }
    }
}
