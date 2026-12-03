if is_plat("linux") then
    target("lindivert_user")
        set_kind("static")
        set_default(false)
        add_files("src/abi.c", "src/handle.c", "src/verdict.c")
        add_includedirs("include", {public = true})
        add_headerfiles("include/lindivert.h", {install = true})
    target_end()
end
