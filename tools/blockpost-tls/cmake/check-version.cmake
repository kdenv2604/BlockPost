# SPDX-License-Identifier: MIT
execute_process(
    COMMAND "${HELPER}" --version
    RESULT_VARIABLE status OUTPUT_VARIABLE output ERROR_VARIABLE errors
)
if(NOT status EQUAL 0 OR errors)
    message(FATAL_ERROR "The pinned helper version probe failed: ${errors}")
endif()
string(FIND "${output}" "OpenSSL ${EXPECTED_OPENSSL} " openssl_position)
string(FIND "${output}" "source=${EXPECTED_REVISION}\n" revision_position)
string(FIND "${output}" "profile=blockpost-pq-tls13-v4\n" profile_position)
if(openssl_position LESS 0 OR revision_position LESS 0 OR profile_position LESS 0)
    message(FATAL_ERROR "Unexpected helper build identity:\n${output}")
endif()
