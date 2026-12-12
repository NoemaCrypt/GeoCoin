#include "geocoin/state/state.hpp"
#include "geocoin/state/state_sidechain_internal.hpp"
#include "geocoin/consensus/consensus.hpp"

#include <limits>

namespace geocoin::state {

namespace {

bool is_input_free_owner_signed_sidechain_tx(core::TransactionType type) {
    return type == core::TransactionType::SPEND_DEPOSIT ||
           type == core::TransactionType::UNLOCK_DEPOSIT ||
           type == core::TransactionType::ISSUE_SIDECHAIN ||
           type == core::TransactionType::REGISTER_ACCOUNTING_SIDECHAIN ||
           type == core::TransactionType::DECOMMISSION_SIDECHAIN;
}

} // namespace

bool ChainState::validate_sidechain_transaction_(
    const core::Transaction& tx,
    bool relay_hardening,
    std::optional<Height> evaluation_height,
    consensus::ValidationState* validation
) const {
    if (!evaluation_height.has_value() &&
        current_height_ == (std::numeric_limits<Height>::max)()) {
        return false;
    }
    const Height check_height = evaluation_height.value_or(current_height_ + 1);
    const bool strict = relay_hardening || consensus::is_transaction_hardening_active(check_height);
    if (is_input_free_owner_signed_sidechain_tx(tx.type) && !tx.verify(strict)) {
        return false;
    }
    SidechainTransition transition;
    const SidechainReadView view = SidechainReadView(*this).with_hardening(relay_hardening);
    return prepare_sidechain_transition(view, tx, check_height, transition, std::nullopt, validation) &&
           (!transition.spends_inputs ||
            verify_owned_utxo_inputs_(tx, nullptr, check_height, strict, validation));
}

} // namespace geocoin::state
