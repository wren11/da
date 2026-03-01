#pragma once
#include "Operations/OperationBase.h"
#include "Operations/GameAddresses.h"

namespace DarkAges {
    namespace Operations {
        class AttackOperation : public OperationBase {
        private:
            uint8_t direction_;
        public:
            AttackOperation(Core::IMemoryManager& memory, uint8_t direction);
            bool Execute() override;
            std::string GetName() const override { return "Attack"; }
        };
    }
}
