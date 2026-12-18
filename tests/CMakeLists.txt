add_executable(stdnet_tests test_stdnet.cpp)
target_link_libraries(stdnet_tests PRIVATE stdnet::stdnet)
if(MSVC)
    target_compile_options(stdnet_tests PRIVATE /W4 /permissive-)
else()
    target_compile_options(stdnet_tests PRIVATE -Wall -Wextra -Wpedantic)
endif()
add_test(NAME stdnet_tests COMMAND stdnet_tests)
set_tests_properties(stdnet_tests PROPERTIES TIMEOUT 120)

# TLS (#33)
if(NOT STDNET_TLS_ENGINE STREQUAL "none")
    add_executable(stdnet_tls_tests test_tls.cpp)
    target_link_libraries(stdnet_tls_tests PRIVATE stdnet::stdnet)
    target_compile_definitions(stdnet_tls_tests PRIVATE STDNET_TEST_FIXTURES="${CMAKE_CURRENT_SOURCE_DIR}/fixtures/tls")
    if(MSVC)
        target_compile_options(stdnet_tls_tests PRIVATE /W4 /permissive-)
    else()
        target_compile_options(stdnet_tls_tests PRIVATE -Wall -Wextra -Wpedantic)
    endif()
    add_test(NAME stdnet_tls_tests COMMAND stdnet_tls_tests)

    # The built-in engine's field arithmetic against fiat-crypto's, proved correct (#55): when STDNET_FIAT_CRYPTO_DIR
    # names a directory with fiat-crypto's p256_64.c, p256_scalar_64.c and curve25519_64.c (fiat-c/src).
    set(STDNET_FIAT_CRYPTO_DIR "" CACHE PATH "fiat-crypto's fiat-c/src, for the differential test of the field arithmetic")
    if(STDNET_FIAT_CRYPTO_DIR)
        enable_language(C)
        add_executable(stdnet_fiat_tests test_fiat.cpp fiat/fiat_bridge.c)
        target_include_directories(stdnet_fiat_tests PRIVATE ${STDNET_FIAT_CRYPTO_DIR})
        target_link_libraries(stdnet_fiat_tests PRIVATE stdnet::stdnet)
        if(NOT MSVC)
            target_compile_options(stdnet_fiat_tests PRIVATE $<$<COMPILE_LANGUAGE:CXX>:-Wall -Wextra -Wpedantic>)
        endif()
        add_test(NAME stdnet_fiat_tests COMMAND stdnet_fiat_tests)
    endif()

    # Every engine against every engine (#33 phase 3): OpenSSL and mbedTLS when they are found.
    add_executable(stdnet_tls_engine_tests test_tls_engines.cpp)
    target_link_libraries(stdnet_tls_engine_tests PRIVATE stdnet::stdnet)
    target_compile_definitions(stdnet_tls_engine_tests PRIVATE STDNET_TEST_FIXTURES="${CMAKE_CURRENT_SOURCE_DIR}/fixtures/tls")
    if(MSVC)
        target_compile_options(stdnet_tls_engine_tests PRIVATE /W4 /permissive-)
    else()
        target_compile_options(stdnet_tls_engine_tests PRIVATE -Wall -Wextra -Wpedantic)
    endif()
    # OpenSSL: Linux and macOS; on Windows only when it is the configured engine (the runners carry
    # partial OpenSSL installations; the tls-openssl-windows job brings vcpkg's, #42).
    if(NOT WIN32 OR STDNET_TLS_ENGINE STREQUAL "openssl")
        find_package(OpenSSL 3.0 QUIET)
    endif()
    if(OPENSSL_FOUND)
        target_link_libraries(stdnet_tls_engine_tests PRIVATE OpenSSL::SSL OpenSSL::Crypto)
        target_compile_definitions(stdnet_tls_engine_tests PRIVATE STDNET_TEST_OPENSSL)
    endif()
    include(${PROJECT_SOURCE_DIR}/cmake/FindStdnetMbedTLS.cmake)
    if(TARGET stdnet_mbedtls)
        target_link_libraries(stdnet_tls_engine_tests PRIVATE stdnet_mbedtls)
        target_compile_definitions(stdnet_tls_engine_tests PRIVATE STDNET_TEST_MBEDTLS)
    endif()
    if(WIN32)
        # The Schannel engine is tested on every Windows build (#43); MSVC links through the
        # header's pragmas, other toolchains need the libraries named.
        target_link_libraries(stdnet_tls_engine_tests PRIVATE secur32 crypt32)
    endif()
    add_test(NAME stdnet_tls_engine_tests COMMAND stdnet_tls_engine_tests)

    # Interoperability with OpenSSL, through the TAPS layer and through tls::stream.
    add_executable(stdnet_tls_server tls_server.cpp)
    target_link_libraries(stdnet_tls_server PRIVATE stdnet::stdnet)
    add_executable(stdnet_tls_client tls_client.cpp)
    target_link_libraries(stdnet_tls_client PRIVATE stdnet::stdnet)
    find_program(STDNET_OPENSSL openssl)
    find_package(Python3 COMPONENTS Interpreter)
    # Linux only: other systems ship other s_client implementations (LibreSSL on macOS).
    if(STDNET_OPENSSL AND Python3_FOUND AND CMAKE_SYSTEM_NAME STREQUAL "Linux")
        foreach(mode taps stream)
            add_test(NAME stdnet_tls_interop_${mode}
                     COMMAND Python3::Interpreter ${CMAKE_CURRENT_SOURCE_DIR}/tls_interop.py $<TARGET_FILE:stdnet_tls_server>
                             ${STDNET_OPENSSL} ${CMAKE_CURRENT_SOURCE_DIR}/fixtures/tls ${mode} ${STDNET_TLS_ENGINE})
            set_tests_properties(stdnet_tls_interop_${mode} PROPERTIES TIMEOUT 120)
            # The client (#33 phase 2) against `openssl s_server`.
            add_test(NAME stdnet_tls_client_interop_${mode}
                     COMMAND Python3::Interpreter ${CMAKE_CURRENT_SOURCE_DIR}/tls_client_interop.py
                             $<TARGET_FILE:stdnet_tls_client> ${STDNET_OPENSSL} ${CMAKE_CURRENT_SOURCE_DIR}/fixtures/tls ${mode}
                             ${STDNET_TLS_ENGINE})
            set_tests_properties(stdnet_tls_client_interop_${mode} PROPERTIES TIMEOUT 180)
        endforeach()
    endif()

    # Constant-time regression of the secret operations under Valgrind Memcheck (Linux, optional).
    find_program(STDNET_VALGRIND valgrind)
    if(STDNET_VALGRIND AND EXISTS /usr/include/valgrind/memcheck.h)
        add_executable(stdnet_tls_constant_time tls_constant_time.cpp)
        target_link_libraries(stdnet_tls_constant_time PRIVATE stdnet::stdnet)
        add_test(NAME stdnet_tls_constant_time
                 COMMAND ${STDNET_VALGRIND} --error-exitcode=1 --quiet $<TARGET_FILE:stdnet_tls_constant_time>)
        set_tests_properties(stdnet_tls_constant_time PROPERTIES TIMEOUT 600)
    endif()

    # libFuzzer target (Clang): -DSTDNET_BUILD_FUZZ=ON; run it with the corpus of tests/fuzz.
    option(STDNET_BUILD_FUZZ "Build the libFuzzer target of the TLS parsers and engine (Clang)" OFF)
    if(STDNET_BUILD_FUZZ)
        add_executable(stdnet_fuzz_tls fuzz/fuzz_tls.cpp)
        target_link_libraries(stdnet_fuzz_tls PRIVATE stdnet::stdnet)
        target_compile_definitions(stdnet_fuzz_tls PRIVATE STDNET_FUZZ_FIXTURES="${CMAKE_CURRENT_SOURCE_DIR}/fixtures/tls")
        target_compile_options(stdnet_fuzz_tls PRIVATE -fsanitize=fuzzer,address,undefined)
        target_link_options(stdnet_fuzz_tls PRIVATE -fsanitize=fuzzer,address,undefined)
    endif()
endif()

# Feature detection (#34), with the headers and, when built, with the named module.
add_executable(stdnet_features test_features.cpp)
target_link_libraries(stdnet_features PRIVATE stdnet::stdnet)
add_test(NAME stdnet_features COMMAND stdnet_features)
if(STDNET_BUILD_MODULE)
    add_executable(stdnet_features_module test_features.cpp)
    target_link_libraries(stdnet_features_module PRIVATE stdnet::module)
    target_compile_definitions(stdnet_features_module PRIVATE STDNET_TEST_MODULE)
    set_target_properties(stdnet_features_module PROPERTIES CXX_SCAN_FOR_MODULES ON)
    add_test(NAME stdnet_features_module COMMAND stdnet_features_module)
endif()

# Mixing configurations fails to link (#34). The same two sources with one configuration link (the
# control); with STDNET_INLINE_DEPTH changed in one of them, the build of the target must fail on
# an unresolved stdnet symbol (or MSVC's detect_mismatch).
add_executable(stdnet_config_match config_mismatch/a.cpp config_mismatch/b.cpp)
target_link_libraries(stdnet_config_match PRIVATE stdnet::stdnet)
math(EXPR STDNET_OTHER_INLINE_DEPTH "${STDNET_INLINE_DEPTH} + 1")
add_library(stdnet_config_other OBJECT config_mismatch/a.cpp)
target_link_libraries(stdnet_config_other PRIVATE stdnet::stdnet)
target_compile_definitions(stdnet_config_other PRIVATE STDNET_INLINE_DEPTH=${STDNET_OTHER_INLINE_DEPTH})
set_target_properties(stdnet_config_other PROPERTIES EXCLUDE_FROM_ALL ON)
add_executable(stdnet_config_mismatch config_mismatch/b.cpp $<TARGET_OBJECTS:stdnet_config_other>)
target_link_libraries(stdnet_config_mismatch PRIVATE stdnet::stdnet)
set_target_properties(stdnet_config_mismatch PROPERTIES EXCLUDE_FROM_ALL ON)
add_test(NAME stdnet_config_mismatch_fails_to_link
         COMMAND ${CMAKE_COMMAND} --build ${CMAKE_BINARY_DIR} --target stdnet_config_mismatch --config $<CONFIG>)
set_tests_properties(stdnet_config_mismatch_fails_to_link PROPERTIES
    PASS_REGULAR_EXPRESSION "undefined reference to `pending\\(stdnet::cfg_|unresolved external symbol.*pending.*stdnet::cfg_|LNK2038.*stdnet_config|Undefined symbols.*pending\\(stdnet::cfg_|undefined symbol: pending\\(stdnet::cfg_"
    TIMEOUT 300)

# Every public header compiles on its own and declares its entities in the configuration namespace
# (a header that opened the namespace before the configuration macros were defined would declare
# them in `stdnet::STDNET_CONFIG_NAMESPACE`). Built, not run.
file(GLOB STDNET_PUBLIC_HEADERS RELATIVE ${PROJECT_SOURCE_DIR}/include
     ${PROJECT_SOURCE_DIR}/include/stdnet/*.hpp)
list(APPEND STDNET_PUBLIC_HEADERS network)
set(STDNET_HEADER_TUS)
foreach(header ${STDNET_PUBLIC_HEADERS})
    string(MAKE_C_IDENTIFIER ${header} id)
    set(tu ${CMAKE_CURRENT_BINARY_DIR}/standalone/${id}.cpp)
    file(CONFIGURE OUTPUT ${tu} CONTENT "#include <${header}>
// Fails if the header declared a namespace literally named STDNET_CONFIG_NAMESPACE.
#pragma push_macro(\"STDNET_CONFIG_NAMESPACE\")
#undef STDNET_CONFIG_NAMESPACE
namespace stdnet { struct STDNET_CONFIG_NAMESPACE; }
#pragma pop_macro(\"STDNET_CONFIG_NAMESPACE\")
int stdnet_standalone_${id}() { return 0; }
")
    list(APPEND STDNET_HEADER_TUS ${tu})
endforeach()
add_library(stdnet_standalone_headers OBJECT ${STDNET_HEADER_TUS})
target_link_libraries(stdnet_standalone_headers PRIVATE stdnet::stdnet)

# The embedded spike (#1): the sender kernel and the echo servers against a W5500 model.
add_executable(stdnet_embedded_tests ${PROJECT_SOURCE_DIR}/embedded/test/host_test.cpp)
target_include_directories(stdnet_embedded_tests PRIVATE ${PROJECT_SOURCE_DIR}/embedded/include)
target_compile_features(stdnet_embedded_tests PRIVATE cxx_std_23)
if(MSVC)
    target_compile_options(stdnet_embedded_tests PRIVATE /W4 /permissive-)
else()
    target_compile_options(stdnet_embedded_tests PRIVATE -Wall -Wextra -Wpedantic)
endif()
add_test(NAME stdnet_embedded_tests COMMAND stdnet_embedded_tests)

# The BSD-sockets backend of the embedded profile (#6): the echo server and the client senders over
# real loopback sockets. POSIX only (the same header builds under ESP-IDF's lwIP sockets).
if(UNIX)
    add_executable(stdnet_embedded_bsd_tests ${PROJECT_SOURCE_DIR}/embedded/test/bsd_test.cpp)
    target_include_directories(stdnet_embedded_bsd_tests PRIVATE ${PROJECT_SOURCE_DIR}/embedded/include)
    target_compile_features(stdnet_embedded_bsd_tests PRIVATE cxx_std_23)
    target_compile_options(stdnet_embedded_bsd_tests PRIVATE -Wall -Wextra -Wpedantic)
    add_test(NAME stdnet_embedded_bsd_tests COMMAND stdnet_embedded_bsd_tests)

    # WebSocket and the WebFront peer over that backend (#6).
    add_executable(stdnet_embedded_websocket_tests ${PROJECT_SOURCE_DIR}/embedded/test/websocket_test.cpp)
    target_include_directories(stdnet_embedded_websocket_tests PRIVATE ${PROJECT_SOURCE_DIR}/embedded/include)
    target_compile_features(stdnet_embedded_websocket_tests PRIVATE cxx_std_23)
    target_compile_options(stdnet_embedded_websocket_tests PRIVATE -Wall -Wextra -Wpedantic)
    add_test(NAME stdnet_embedded_websocket_tests COMMAND stdnet_embedded_websocket_tests)
    # The real WebFront.js against that peer, in Node, when STDNET_WEBFRONT_JS names WebFront's js/core/WebFront.js.
    add_executable(stdnet_embedded_webfront_demo ${PROJECT_SOURCE_DIR}/embedded/test/webfront_demo.cpp)
    target_include_directories(stdnet_embedded_webfront_demo PRIVATE ${PROJECT_SOURCE_DIR}/embedded/include)
    target_compile_features(stdnet_embedded_webfront_demo PRIVATE cxx_std_23)
    target_compile_options(stdnet_embedded_webfront_demo PRIVATE -Wall -Wextra -Wpedantic)
    set(STDNET_WEBFRONT_JS "" CACHE FILEPATH "WebFront's js/core/WebFront.js, for the WebFront peer's test in Node")
    find_program(STDNET_NODE node)
    if(STDNET_WEBFRONT_JS AND STDNET_NODE)
        add_test(NAME stdnet_embedded_webfront_node
                 COMMAND ${STDNET_NODE} ${PROJECT_SOURCE_DIR}/embedded/test/webfront_peer.mjs ${STDNET_WEBFRONT_JS}
                         $<TARGET_FILE:stdnet_embedded_webfront_demo>)
    endif()

    # TLS over that backend (#6): the engine of the build driven by the embedded senders.
    if(NOT STDNET_TLS_ENGINE STREQUAL "none")
        add_executable(stdnet_embedded_tls_tests ${PROJECT_SOURCE_DIR}/embedded/test/tls_test.cpp)
        target_include_directories(stdnet_embedded_tls_tests PRIVATE ${PROJECT_SOURCE_DIR}/embedded/include)
        target_link_libraries(stdnet_embedded_tls_tests PRIVATE stdnet::stdnet)
        target_compile_definitions(stdnet_embedded_tls_tests PRIVATE STDNET_TEST_FIXTURES="${CMAKE_CURRENT_SOURCE_DIR}/fixtures/tls")
        target_compile_options(stdnet_embedded_tls_tests PRIVATE -Wall -Wextra -Wpedantic)
        add_test(NAME stdnet_embedded_tls_tests COMMAND stdnet_embedded_tls_tests)
    endif()
endif()
