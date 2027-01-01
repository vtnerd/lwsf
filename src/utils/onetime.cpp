// Copyright (c) 2026, The Monero Project
// 
// All rights reserved.
// 
// Redistribution and use in source and binary forms, with or without modification, are
// permitted provided that the following conditions are met:
// 
// 1. Redistributions of source code must retain the above copyright notice, this list of
//    conditions and the following disclaimer.
// 
// 2. Redistributions in binary form must reproduce the above copyright notice, this list
//    of conditions and the following disclaimer in the documentation and/or other
//    materials provided with the distribution.
// 
// 3. Neither the name of the copyright holder nor the names of its contributors may be
//    used to endorse or promote products derived from this software without specific
//    prior written permission.
// 
// THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY
// EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF
// MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL
// THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
// SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO,
// PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
// INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT,
// STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF
// THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

#include "onetime.h"

#include "backend.h"
#include "error.h"

bool lwsf::internal::detect_duplicate::is_preferred(tx_map& map, const crypto::hash& tx_hash, const crypto::public_key& onetime, const std::uint64_t amount)
{
  auto is_onetime = onetimes.try_emplace(onetime, tx_hash);
  if (is_onetime.second)
    return true;

  /* Helps guard against bad `map.erase(...)` calls; should be impossible
    as index is fed into hash that generates `onetime`. */
  if (tx_hash == is_onetime.first->second)
    return false;

  const auto existing = map.at(is_onetime.first->second);
  LWSF_VERIFY(existing);

  const auto cleanup = [&] ()
  {
    const auto old_hash = is_onetime.first->second;
    is_onetime.first->second = tx_hash;
    existing->receives.erase(onetime);
    if (existing->receives.empty() && existing->spends.empty())
      map.erase(old_hash);
  };

  const auto is_spent = spent.find(onetime);
  if (is_spent != spent.end())
  {
    if (existing->receives.at(onetime).amount == is_spent->second)
      return false; // already received and spent
    cleanup();
    return true; // wrong output being tracked (spent different amount)
  }

  if (amount <= existing->receives.at(onetime).amount)
    return false; // older amount is better
  cleanup();
  return true; // new output is better than old
}

