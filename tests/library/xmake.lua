if is_plat("linux") and is_host("linux") then
    target("lindivert_library_test")
        set_kind("binary")
        set_default(false)
        add_files("abi_test.c", "../../library/src/abi.c", "../../library/src/handle.c", "../../library/src/verdict.c",
                  "../../library/src/inject.c",
                  "../../library/src/checksums.c", "../../library/src/address.c",
                  "../../library/src/open.cc", "../../library/src/filter_program.cc", "../../library/src/filter_helpers.cc",
                  "../../library/src/filter/filter_lexer.cc", "../../library/src/filter/filter_parser.cc",
                  "../../library/src/filter/filter_compiler.cc")
        add_includedirs("../../library/include", "../../library/src", "../../library/src/filter", "../../module/include")
        add_tests("default")
    target_end()

    target("lindivert_packet_parser_test")
        set_kind("binary")
        set_default(false)
        add_files("packet_parser_test.c", "../../library/src/packet_parser.c")
        add_includedirs("../../library/include")
        add_tests("default")
    target_end()

    target("lindivert_address_helpers_test")
        set_kind("binary")
        set_default(false)
        add_files("address_helpers_test.c", "../../library/src/address.c")
        add_includedirs("../../library/include")
        add_tests("default")
    target_end()
end
