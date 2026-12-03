if is_plat("linux") then
    target("lindivert_user")
        set_kind("static")
        set_default(false)
        add_files("src/abi.c", "src/handle.c", "src/verdict.c", "src/checksums.c", "src/packet_parser.c", "src/address.c",
                  "src/open.cc", "src/filter_program.cc")
        add_files("src/filter/filter_lexer.cc", "src/filter/filter_parser.cc", "src/filter/filter_compiler.cc")
        add_includedirs("include", {public = true})
        add_includedirs("src", "src/filter", "../../module/include")
        add_headerfiles("include/lindivert.h", {install = true})
    target_end()
end
