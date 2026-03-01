#pragma once
#include "Operations/OperationBase.h"

namespace DarkAges {
    namespace Operations {
        class RefreshOperation : public OperationBase {
        public:
            explicit RefreshOperation(Core::IMemoryManager& memory);
            bool Execute() override;
            std::string GetName() const override { return "Refresh"; }
        };
    }
}
