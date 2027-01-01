# Copyright (c) 2024, The Monero Project
#
# All rights reserved.
#
# Redistribution and use in source and binary forms, with or without modification, are
# permitted provided that the following conditions are met:
#
# 1. Redistributions of source code must retain the above copyright notice, this list of
#    conditions and the following disclaimer.
#
# 2. Redistributions in binary form must reproduce the above copyright notice, this list
#    of conditions and the following disclaimer in the documentation and/or other
#    materials provided with the distribution.
#
# 3. Neither the name of the copyright holder nor the names of its contributors may be
#    used to endorse or promote products derived from this software without specific
#    prior written permission.
#
# THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY
# EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF
# MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL
# THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
# SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO,
# PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
# INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT,
# STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF
# THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

include_directories(.)
add_subdirectory(net)
add_subdirectory(wire)

set(lwsf_sources
  address_book.cpp
  backend.cpp
  error.cpp
  lwsf_rpc.cpp
  pending_transaction.cpp
  subaddress_account.cpp
  subaddress_minor.cpp
  transaction_history.cpp
  transaction_info.cpp
  utils/ascii.cpp
  utils/encrypted_file.cpp
  utils/onetime.cpp
  wallet.cpp
  wallet_manager.cpp
)
set(lwsf_headers
  backend.h
  error.h
  lwsf_config.h
  lwsf_rpc.h
  pending_transaction.h
  transaction_history.h
  transaction_info.h
  utils/ascii.h
  utils/encrypted_file.h
  utils/numeric.h
  utils/onetime.h
  wallet.h
)

add_library(lwsf-api ${lwsf_sources} ${lwsf_headers})

set(LWSF_COMPILE_DEFINITIONS)
if (${LWSF_MASTER_ENABLE})
  list(APPEND LWSF_COMPILE_DEFINITIONS "LWSF_MASTER_ENABLE")
endif()

set(LWSF_POLYSEED_INCLUDE "")
set(LWSF_POLYSEED_LIBRARY "")
if (NOT ("${LWSF_POLYSEED_SOURCE}" STREQUAL ""))
  list(APPEND LWSF_COMPILE_DEFINITIONS "LWSF_POLYSEED_ENABLE")
  set(LWSF_POLYSEED_INCLUDE "${LWSF_POLYSEED_SOURCE}/include")
  set(LWSF_POLYSEED_LIBRARY polyseed)
endif()

target_compile_definitions(lwsf-api PUBLIC ${LWSF_COMPILE_DEFINITIONS})
target_include_directories(lwsf-api
  PUBLIC
    "${lwsf_SOURCE_DIR}/include"
  PRIVATE
    ${LWSF_POLYSEED_INCLUDE}
    "."
)

set(SSP "")
if (WIN32)
  set(SSP "-lssp")
endif()

target_link_libraries(lwsf-api
  PUBLIC
    monero::libraries
  PRIVATE
    lwsf-net
    lwsf-wire
    lwsf-wire-json
    lwsf-wire-msgpack
    lwsf-wire-wrapper
    ${Boost_FILESYSTEM_LIBRARY}
    ${Boost_THREAD_LIBRARY}
    ${sodium_LIBRARY_RELEASE}
    ${LWSF_POLYSEED_LIBRARY}
    Threads::Threads
    ${SSP}
)

if (NOT WIN32)
  add_executable(lwsf-ledger ledger_main.cpp)
  target_link_libraries(lwsf-ledger
    PRIVATE
      lwsf-api
      ${Boost_PROGRAM_OPTIONS_LIBRARY}
  )
endif()

