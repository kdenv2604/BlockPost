# SPDX-License-Identifier: MIT
get_filename_component(tool_name "${DEPENDENCY_TOOL}" NAME_WE)
string(TOLOWER "${tool_name}" tool_name)
set(arguments "${HELPER}")
if(tool_name STREQUAL "dumpbin")
    list(PREPEND arguments /dependents)
elseif(tool_name STREQUAL "otool")
    list(PREPEND arguments -L)
endif()
execute_process(
    COMMAND "${DEPENDENCY_TOOL}" ${arguments}
    RESULT_VARIABLE status
    OUTPUT_VARIABLE imports
    ERROR_VARIABLE errors
)
if(NOT status EQUAL 0)
    message(FATAL_ERROR "Could not read the helper's dynamic imports: ${errors}")
endif()
string(TOLOWER "${imports}" imports)
if(imports MATCHES "lib(ssl|crypto)[-_.]")
    message(FATAL_ERROR "The helper imports a dynamic OpenSSL library:\n${imports}")
endif()
