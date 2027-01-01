// Copyright (c) 2025, The Monero Project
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

#include "framework.test.h"

#include <stdexcept>
#include "backend.h"
#include "crypto/crypto.h" // monero/src
#include "utils/onetime.h"

namespace
{
  using duplicates = lwsf::internal::detect_duplicate;
  struct fake_tx
  {
    crypto::hash id;
    crypto::public_key onetime;
    std::uint64_t amount;

    fake_tx(const std::uint64_t amount)
      : id(crypto::rand<crypto::hash>()),
        onetime(crypto::rand<crypto::public_key>()),
        amount(amount)
    {}

    bool is_preferred(duplicates& src, duplicates::tx_map& map) const
    {
      return src.is_preferred(map, id, onetime, amount);
    }
  };
}

LWS_CASE("util::detect_duplicate")
{
  lwsf::internal::detect_duplicate duplicates{};
  EXPECT(duplicates.onetimes.empty());
  EXPECT(duplicates.spent.empty());

  lwsf::internal::detect_duplicate::tx_map map{};
  EXPECT(map.empty());

  const fake_tx tx{5};
  EXPECT(tx.is_preferred(duplicates, map));
  EXPECT(map.empty());
  EXPECT(duplicates.onetimes.size() == 1);
  EXPECT(duplicates.onetimes.count(tx.onetime) == 1);
  EXPECT(duplicates.onetimes.at(tx.onetime) == tx.id);
  EXPECT(duplicates.spent.empty());

  EXPECT(!tx.is_preferred(duplicates, map));
  EXPECT(map.empty());
  EXPECT(duplicates.onetimes.size() == 1);
  EXPECT(duplicates.onetimes.count(tx.onetime) == 1);
  EXPECT(duplicates.onetimes.at(tx.onetime) == tx.id);
  EXPECT(duplicates.spent.empty());

  {
    fake_tx temp{5};
    temp.onetime = tx.onetime;

    EXPECT_THROWS_AS(temp.is_preferred(duplicates, map), std::out_of_range);
    EXPECT(map.empty());
    EXPECT(duplicates.onetimes.size() == 1);
    EXPECT(duplicates.onetimes.count(tx.onetime) == 1);
    EXPECT(duplicates.onetimes.at(tx.onetime) == tx.id);
    EXPECT(duplicates.spent.empty());

    auto mapped = map.try_emplace(tx.id, nullptr);
    EXPECT(mapped.second);
    EXPECT(map.size() == 1);
    EXPECT(map.count(tx.id) == 1);

    EXPECT_THROWS_AS(temp.is_preferred(duplicates, map), std::invalid_argument);
    EXPECT(map.size() == 1);
    EXPECT(map.count(tx.id) == 1);
    EXPECT(duplicates.onetimes.size() == 1);
    EXPECT(duplicates.onetimes.count(tx.onetime) == 1);
    EXPECT(duplicates.onetimes.at(tx.onetime) == tx.id);
    EXPECT(duplicates.spent.empty());

    mapped.first->second = std::make_shared<lwsf::internal::backend::transaction>();
    mapped.first->second->id = tx.id;
    EXPECT_THROWS(temp.is_preferred(duplicates, map));
    EXPECT(map.size() == 1);
    EXPECT(map.count(tx.id) == 1);
    EXPECT(duplicates.onetimes.size() == 1);
    EXPECT(duplicates.onetimes.count(tx.onetime) == 1);
    EXPECT(duplicates.onetimes.at(tx.onetime) == tx.id);
    EXPECT(duplicates.spent.empty());

    auto received = mapped.first->second->receives.try_emplace(tx.onetime);
    EXPECT(received.second);
    received.first->second.amount = tx.amount;

    EXPECT(!temp.is_preferred(duplicates, map));
    EXPECT(map.size() == 1);
    EXPECT(map.count(tx.id) == 1);
    EXPECT(map.at(tx.id)->receives.size() == 1);
    EXPECT(map.at(tx.id)->receives.count(tx.onetime) == 1);
    EXPECT(map.at(tx.id)->receives.at(tx.onetime).amount == tx.amount);
    EXPECT(duplicates.onetimes.size() == 1);
    EXPECT(duplicates.onetimes.count(tx.onetime) == 1);
    EXPECT(duplicates.onetimes.at(tx.onetime) == tx.id);
    EXPECT(duplicates.spent.empty());
  }

  crypto::hash id2{};
  {
    fake_tx tx2{6};
    tx2.onetime = tx.onetime;
    id2 = tx2.id;

    EXPECT(tx2.is_preferred(duplicates, map));
    EXPECT(map.empty());
    EXPECT(duplicates.onetimes.size() == 1);
    EXPECT(duplicates.onetimes.count(tx.onetime) == 1);
    EXPECT(duplicates.onetimes.at(tx.onetime) == tx2.id);
    EXPECT(duplicates.spent.empty());

    duplicates.spent.try_emplace(tx2.onetime, tx2.amount);
    auto real_tx = std::make_shared<lwsf::internal::backend::transaction>();
    real_tx->id = tx2.id;
    auto received = real_tx->receives.try_emplace(tx2.onetime);
    received.first->second.amount = tx2.amount;
    map.try_emplace(tx2.id, real_tx);
  }

  {
    fake_tx tx2{7};
    tx2.onetime = tx.onetime;

    EXPECT(!tx2.is_preferred(duplicates, map));
    EXPECT(map.size() == 1);
    EXPECT(map.count(id2) == 1);
    EXPECT(map.at(id2)->receives.size() == 1);
    EXPECT(map.at(id2)->receives.count(tx.onetime) == 1);
    EXPECT(map.at(id2)->receives.at(tx.onetime).amount == 6);
    EXPECT(duplicates.onetimes.size() == 1);
    EXPECT(duplicates.onetimes.count(tx.onetime) == 1);
    EXPECT(duplicates.onetimes.at(tx.onetime) == id2);
    EXPECT(duplicates.spent.size() == 1);
    EXPECT(duplicates.spent.count(tx.onetime) == 1);
    EXPECT(duplicates.spent.at(tx.onetime) == 6);

    map.at(id2)->receives.at(tx.onetime).amount = 5;
    EXPECT(tx2.is_preferred(duplicates, map));
    EXPECT(map.empty());
    EXPECT(duplicates.onetimes.size() == 1);
    EXPECT(duplicates.onetimes.count(tx.onetime) == 1);
    EXPECT(duplicates.onetimes.at(tx.onetime) == tx2.id);
    EXPECT(id2 != tx2.id);
    EXPECT(duplicates.spent.size() == 1);
    EXPECT(duplicates.spent.count(tx.onetime) == 1);
    EXPECT(duplicates.spent.at(tx.onetime) == 6);

    id2 = tx2.id;
    duplicates.spent.clear();
    auto real_tx = std::make_shared<lwsf::internal::backend::transaction>();
    real_tx->id = tx2.id;
    auto received = real_tx->receives.try_emplace(tx2.onetime);
    received.first->second.amount = tx2.amount;
    auto spend = real_tx->spends.try_emplace(crypto::rand<crypto::key_image>());
    spend.first->second.amount = 1;
    map.try_emplace(tx2.id, real_tx);
  }

  {
    fake_tx tx2{8};
    tx2.onetime = tx.onetime;

    EXPECT(tx2.is_preferred(duplicates, map));
    EXPECT(map.size() == 1);
    EXPECT(map.count(id2) == 1);
    EXPECT(map.at(id2)->receives.empty());
    EXPECT(map.at(id2)->spends.size() == 1);
    EXPECT(map.at(id2)->spends.begin()->second.amount == 1);
    EXPECT(duplicates.onetimes.size() == 1);
    EXPECT(duplicates.onetimes.count(tx.onetime) == 1);
    EXPECT(duplicates.onetimes.at(tx.onetime) == tx2.id);
    EXPECT(id2 != tx2.id);
    EXPECT(duplicates.spent.empty());

    id2 = tx2.id;
    duplicates.spent.try_emplace(tx2.onetime, tx2.amount);
    auto real_tx = std::make_shared<lwsf::internal::backend::transaction>();
    real_tx->id = tx2.id;
    auto received = real_tx->receives.try_emplace(tx2.onetime);
    received.first->second.amount = tx2.amount;
    auto spend = real_tx->spends.try_emplace(crypto::rand<crypto::key_image>());
    spend.first->second.amount = 2;
    map.try_emplace(tx2.id, real_tx);
  }

  {
    fake_tx tx2{9};
    tx2.onetime = tx.onetime;

    EXPECT(!tx2.is_preferred(duplicates, map));
    EXPECT(map.size() == 2);
    EXPECT(map.count(id2) == 1);
    EXPECT(map.at(id2)->receives.size() == 1);
    EXPECT(map.at(id2)->receives.count(tx.onetime) == 1);
    EXPECT(map.at(id2)->receives.at(tx.onetime).amount == 8);
    EXPECT(duplicates.onetimes.size() == 1);
    EXPECT(duplicates.onetimes.count(tx.onetime) == 1);
    EXPECT(duplicates.onetimes.at(tx.onetime) == id2);
    EXPECT(duplicates.spent.size() == 1);
    EXPECT(duplicates.spent.count(tx.onetime) == 1);
    EXPECT(duplicates.spent.at(tx.onetime) == 8);

    map.at(id2)->receives.at(tx.onetime).amount = 5;
    EXPECT(tx2.is_preferred(duplicates, map));
    EXPECT(map.size() == 2);
    EXPECT(map.count(id2) == 1);
    EXPECT(map.at(id2)->receives.empty());
    EXPECT(map.at(id2)->spends.size() == 1);
    EXPECT(map.at(id2)->spends.begin()->second.amount == 2);
    EXPECT(duplicates.onetimes.size() == 1);
    EXPECT(duplicates.onetimes.count(tx.onetime) == 1);
    EXPECT(duplicates.onetimes.at(tx.onetime) == tx2.id);
    EXPECT(id2 != tx2.id);
    EXPECT(duplicates.spent.size() == 1);
    EXPECT(duplicates.spent.count(tx.onetime) == 1);
    EXPECT(duplicates.spent.at(tx.onetime) == 8);
  }
}
