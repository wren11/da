#include "pch.h"
#include "Operations/RefreshOperation.h"
#include "Operations/PacketOperation.h"

namespace DarkAges {
    namespace Operations {

        RefreshOperation::RefreshOperation(Core::IMemoryManager& memory)
            : OperationBase(memory) {
        }

        bool RefreshOperation::Execute() {
            // Dark Ages refresh/request stats packet: opcode 0x38
            // Format: [0x38]
            std::vector<BYTE> payload;
            payload.push_back(0x38);
            PacketOperation op(memory_manager_, payload);
            return op.Execute();
        }
    }
}
