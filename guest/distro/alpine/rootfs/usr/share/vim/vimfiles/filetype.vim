# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors

" Alpine enables syntax in the system vimrc. Select the smaller backtracking
" engine before Vim compiles the filetype patterns on low-memory guests.
if &regexpengine == 0 && filereadable('/proc/meminfo')
  if str2nr(split(readfile('/proc/meminfo', '', 1)[0])[1]) <= 65536
    set regexpengine=1
  endif
endif
