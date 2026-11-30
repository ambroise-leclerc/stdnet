set(STDNET_EXAMPLES http_hello taps_get echo_senders)
if(NOT STDNET_TLS_ENGINE STREQUAL "none")
    list(APPEND STDNET_EXAMPLES https_hello)
endif()
foreach(example ${STDNET_EXAMPLES})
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

# A public HTTPS server validated with the Web PKI (#42), with OpenSSL's own locations made empty:
# the platform's roots (system_trust_anchors) must be enough. Needs the network: opt-in.
option(STDNET_TEST_NETWORK "Add the tests that reach public servers" OFF)
if(STDNET_TEST_NETWORK AND STDNET_TLS_ENGINE MATCHES "^(openssl|schannel)$")
    add_test(NAME example_taps_get_web_pki COMMAND taps_get example.com 443 / web-pki)
    set_tests_properties(example_taps_get_web_pki PROPERTIES TIMEOUT 60
                         ENVIRONMENT "SSL_CERT_FILE=${CMAKE_CURRENT_BINARY_DIR}/no-such-file.pem;SSL_CERT_DIR=${CMAKE_CURRENT_BINARY_DIR}/no-such-dir"
                         PASS_REGULAR_EXPRESSION "HTTP/1[.]1 200")
endif()
if(STDNET_BUILD_MODULE)
    add_test(NAME example_echo_senders_module COMMAND echo_senders_module)
endif()
