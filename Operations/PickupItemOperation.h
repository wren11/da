#pragma once
#include "Operations/OperationBase.h"
#include "Operations/GameAddresses.h"

namespace DarkAges {
    namespace Operations {
        class PickupItemOperation : public OperationBase {
        private:
            uint8_t slot_;
        public:
            PickupItemOperation(Core::IMemoryManager& memory, uint8_t ground_slot = 0);
            bool Execute() override;
            std::string GetName() const override { return "PickupItem"; }
        };
    }
}
