add_executable(inspector-dump
    inspector_dump.cpp
)

target_link_libraries(inspector-dump PRIVATE inspector_core)
target_compile_definitions(inspector-dump PRIVATE
    INSPECTOR_VERSION_STR="${INSPECTOR_VERSION_STRING}"
)
target_compile_options(inspector-dump PRIVATE
    -Wall
    -Wextra
    -Wpedantic
    -Werror
)
