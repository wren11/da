#pragma once
#include "Operations/OperationBase.h"
#include "Operations/GameAddresses.h"

namespace DarkAges {
    namespace Operations {
        class SpellCastOperation : public OperationBase {
        private:
            uint8_t spell_slot_;
            DWORD target_serial_;
        public:
            SpellCastOperation(Core::IMemoryManager& memory, uint8_t slot, DWORD target = 0);
            bool Execute() override;
            std::string GetName() const override { return "SpellCast"; }
        };
    }
}
