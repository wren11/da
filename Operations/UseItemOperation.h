#pragma once
#include "Operations/OperationBase.h"

namespace DarkAges {
    namespace Operations {
        class UseItemOperation : public OperationBase {
        private:
            uint8_t inventory_slot_;
        public:
            UseItemOperation(Core::IMemoryManager& memory, uint8_t slot);
            bool Execute() override;
            std::string GetName() const override { return "UseItem"; }
        };
    }
}
