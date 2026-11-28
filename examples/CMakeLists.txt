foreach(example http_hello taps_get echo_senders)
    add_executable(${example} ${example}.cpp)
    target_link_libraries(${example} PRIVATE stdnet::stdnet)
    if(STDNET_BUILD_MODULE)
        # The same source with `import stdnet;` instead of `#include <network>` (#34).
        add_executable(${example}_module ${example}.cpp)
        target_link_libraries(${example}_module PRIVATE stdnet::module)
        target_compile_definitions(${example}_module PRIVATE STDNET_EXAMPLE_MODULE)
        # The project allows CMake < 3.28 (policy CMP0155 unset): ask for the module scan explicitly.
        set_target_properties(${example}_module PROPERTIES CXX_SCAN_FOR_MODULES ON)
    endif()
endforeach()

add_test(NAME example_echo_senders COMMAND echo_senders)
if(STDNET_BUILD_MODULE)
    add_test(NAME example_echo_senders_module COMMAND echo_senders_module)
endif()
