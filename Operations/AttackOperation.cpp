#include "pch.h"
#include "Operations/AttackOperation.h"
#include "Operations/PacketOperation.h"

namespace DarkAges {
    namespace Operations {

        AttackOperation::AttackOperation(Core::IMemoryManager& memory, uint8_t direction)
            : OperationBase(memory), direction_(direction) {
        }

        bool AttackOperation::Execute() {
            // Dark Ages basic attack (assail) packet: opcode 0x13
            // Format: [0x13][direction]
            // Direction: 0=North, 1=East, 2=South, 3=West
            std::vector<BYTE> payload;
            payload.push_back(0x13);
            payload.push_back(direction_);
            PacketOperation op(memory_manager_, payload);
            return op.Execute();
        }
    }
}
