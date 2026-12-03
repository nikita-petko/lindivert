-- The Lindivert packet-diversion module (capture, hold, modify, inject, filter programs; ABI version 1).
target("swdivert")
    add_rules("lindivert.module")
    -- lagsw's backend embeds the module before lagsw's own build steps start, not only before it links.
    set_policy("build.fence", true)
    add_files("main.c", "ring.c", "hook.c", "hold.c", "inject.c", "prog.c")
    add_includedirs("../include")
    add_headerfiles("../include/swdivert_abi.h", "../include/swdivert_vm.h", "swdivert.h")
target_end()
