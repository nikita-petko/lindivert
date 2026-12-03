target("lindivert_user")
    set_kind("static")
    set_default(false)
    set_basename("lindivert")
    add_files("src/checksums.c", "src/packet_parser.c", "src/address.c")
    add_includedirs("include", {public = true})
    add_headerfiles("include/lindivert.h", {install = true})

    if is_plat("linux") then
        add_files("src/abi.c", "src/handle.c", "src/verdict.c", "src/inject.c", "src/open.cc", "src/filter_program.cc", "src/filter_helpers.cc")
        add_files("src/filter/filter_lexer.cc", "src/filter/filter_parser.cc", "src/filter/filter_compiler.cc")
        add_includedirs("src", "src/filter", "../module/include")
    end
target_end()
