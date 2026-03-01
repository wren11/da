#pragma once
#include "Operations/OperationBase.h"
#include "Operations/GameAddresses.h"

namespace DarkAges {
    namespace Operations {
        class UseSkillOperation : public OperationBase {
        private:
            uint8_t skill_slot_;
        public:
            UseSkillOperation(Core::IMemoryManager& memory, uint8_t slot);
            bool Execute() override;
            std::string GetName() const override { return "UseSkill"; }
        };
    }
}
