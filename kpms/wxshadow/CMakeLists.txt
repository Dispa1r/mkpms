add_kpm_module(wxshadow
    wxshadow.c
    wxshadow_pgtable.c
    wxshadow_handlers.c
    wxshadow_bp.c
    wxshadow_scan.c
)

# Build client tool (userspace)
add_executable(wxshadow_client wxshadow_client.c)
if(APPLE)
    target_link_options(wxshadow_client PRIVATE -Wl,-dead_strip)
elseif(ANDROID)
    target_link_options(wxshadow_client PRIVATE -Wl,--gc-sections -s)
else()
    target_link_options(wxshadow_client PRIVATE -static -s)
endif()
