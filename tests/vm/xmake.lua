if is_plat("linux") and is_host("linux") then
    target("lindivert_vm_test")
        set_kind("binary")
        set_default(false)
        add_files("vm_test.c")
        add_includedirs("../../module/include")
        add_tests("default")
    target_end()
end
