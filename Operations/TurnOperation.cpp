#include "pch.h"
#include "Operations/TurnOperation.h"
#include "Operations/PacketOperation.h"

namespace DarkAges {
    namespace Operations {

        TurnOperation::TurnOperation(Core::IMemoryManager& memory, uint8_t direction)
            : OperationBase(memory), direction_(direction) {
        }

        bool TurnOperation::Execute() {
            // Dark Ages turn packet: opcode 0x11
            // Format: [0x11][direction]
            // Direction: 0=North, 1=East, 2=South, 3=West
            std::vector<BYTE> payload;
            payload.push_back(0x11);
            payload.push_back(direction_);
            PacketOperation op(memory_manager_, payload);
            return op.Execute();
        }
    }
}
