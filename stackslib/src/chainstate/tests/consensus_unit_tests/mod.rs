// Copyright (C) 2026 Stacks Open Internet Foundation
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with this program.  If not, see <http://www.gnu.org/licenses/>.

//! Consensus unit tests: small, targeted tests that pin the observable,
//! consensus-critical behavior of a specific change across epochs and Clarity
//! versions.
mod epoch_40_read_budget;
mod epoch_41_callable_type_size;
mod epoch_41_contract_name_limit;
mod epoch_41_exact_argument_count;
mod epoch_41_fold_initial_value;
mod epoch_41_force_latest;
mod epoch_41_implicit_cast;
mod epoch_41_local_trait_lookup;
mod epoch_41_reserved_names;
mod epoch_41_restrict_assets;
mod epoch_41_tuple_supertype;
mod epoch_42_get_bitcoin_tx_output_tx_structure;
mod special_map;
