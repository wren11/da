#include "pch.h"
#include "Operations/UseSkillOperation.h"
#include "Operations/PacketOperation.h"

namespace DarkAges {
    namespace Operations {

        UseSkillOperation::UseSkillOperation(Core::IMemoryManager& memory, uint8_t slot)
            : OperationBase(memory), skill_slot_(slot) {
        }

        bool UseSkillOperation::Execute() {
            // Dark Ages skill use packet: opcode 0x0F
            // Format: [0x0F][skill_slot]
            std::vector<BYTE> payload;
            payload.push_back(0x0F);
            payload.push_back(skill_slot_);
            PacketOperation op(memory_manager_, payload);
            return op.Execute();
        }
    }
}
