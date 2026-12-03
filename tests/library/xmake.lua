if is_plat("linux") and is_host("linux") then
    target("lindivert_library_test")
        set_kind("binary")
        set_default(false)
        add_files("abi_test.c", "../../library/src/abi.c", "../../library/src/handle.c", "../../library/src/verdict.c")
        add_includedirs("../../library/include")
        add_tests("default")
    target_end()
end
