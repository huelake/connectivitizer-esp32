# The library as an ESP-IDF component: put this folder into your project's "components" folder.
idf_component_register(
    SRC_DIRS "src" "src/port" "src/vendor"
    INCLUDE_DIRS "src"
    PRIV_REQUIRES esp-tls esp_netif esp_timer lwip esp_http_server app_update bootloader_support
)
# The vendored sources are compiled as their authors publish them; their warnings are not ours to fix.
set_source_files_properties(src/vendor/monocypher.c src/vendor/uECC.c src/vendor/ikcp.c src/vendor/mlkem_native.c src/vendor/mldsa_native.c
    PROPERTIES COMPILE_OPTIONS "-w")
