# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
# Convert a binary file (${INPUT}) into a C header (${OUTPUT}) defining
# static const unsigned char ${SYMBOL}[] and sizeof(${SYMBOL}).
if(NOT DEFINED INPUT OR NOT DEFINED OUTPUT OR NOT DEFINED SYMBOL)
    message(FATAL_ERROR "Usage: cmake -DINPUT=... -DOUTPUT=... -DSYMBOL=... -P bin2header.cmake")
endif()

file(READ "${INPUT}" HEX_DATA HEX)
string(LENGTH "${HEX_DATA}" HEX_LEN)
math(EXPR BYTE_LEN "${HEX_LEN} / 2")

string(REGEX REPLACE "([0-9a-f][0-9a-f])" "0x\\1," C_BYTES "${HEX_DATA}")
string(REGEX REPLACE "((0x[0-9a-f][0-9a-f],){16})" "\\1\n    " C_BYTES_FMT "${C_BYTES}")

get_filename_component(OUT_DIR "${OUTPUT}" DIRECTORY)
file(MAKE_DIRECTORY "${OUT_DIR}")

file(WRITE "${OUTPUT}"
"/* Auto-generated from ${INPUT} (${BYTE_LEN} bytes). Do not edit. */\n"
"#pragma once\n"
"#include <stddef.h>\n"
"static const unsigned char ${SYMBOL}[${BYTE_LEN}] = {\n"
"    ${C_BYTES_FMT}\n"
"};\n"
"static const size_t ${SYMBOL}_len = ${BYTE_LEN}U;\n"
)
