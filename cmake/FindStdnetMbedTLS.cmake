# Locates mbedTLS 3.6.3 or a later 3.6 (the LTS line, TLS 1.3; #54: the engine reads two private members, so the
# tested line only) for the mbedTLS engine (#33 phase 3) and defines the
# interface target stdnet_mbedtls when it is found. Uses the package's CMake configuration when it
# is installed, else the headers and the three libraries (as Debian and Ubuntu ship them).
if(TARGET stdnet_mbedtls)
    return()
endif()
find_package(MbedTLS 3.6.3 QUIET CONFIG)
if(MbedTLS_FOUND AND MbedTLS_VERSION VERSION_LESS 3.7)
    add_library(stdnet_mbedtls INTERFACE IMPORTED GLOBAL)
    target_link_libraries(stdnet_mbedtls INTERFACE MbedTLS::mbedtls MbedTLS::mbedx509 MbedTLS::mbedcrypto)
    return()
endif()
find_path(STDNET_MBEDTLS_INCLUDE_DIR mbedtls/ssl.h)
find_library(STDNET_MBEDTLS_LIBRARY mbedtls)
find_library(STDNET_MBEDX509_LIBRARY mbedx509)
find_library(STDNET_MBEDCRYPTO_LIBRARY mbedcrypto)
if(STDNET_MBEDTLS_INCLUDE_DIR AND STDNET_MBEDTLS_LIBRARY AND STDNET_MBEDX509_LIBRARY AND STDNET_MBEDCRYPTO_LIBRARY)
    file(STRINGS ${STDNET_MBEDTLS_INCLUDE_DIR}/mbedtls/build_info.h STDNET_MBEDTLS_VERSION_LINE
         REGEX "^#define MBEDTLS_VERSION_STRING +\"[0-9.]+\"")
    string(REGEX MATCH "[0-9]+\\.[0-9]+\\.[0-9]+" STDNET_MBEDTLS_VERSION "${STDNET_MBEDTLS_VERSION_LINE}")
    if(STDNET_MBEDTLS_VERSION VERSION_GREATER_EQUAL 3.6.3 AND STDNET_MBEDTLS_VERSION VERSION_LESS 3.7)
        add_library(stdnet_mbedtls INTERFACE IMPORTED GLOBAL)
        target_include_directories(stdnet_mbedtls INTERFACE ${STDNET_MBEDTLS_INCLUDE_DIR})
        target_link_libraries(stdnet_mbedtls INTERFACE ${STDNET_MBEDTLS_LIBRARY} ${STDNET_MBEDX509_LIBRARY} ${STDNET_MBEDCRYPTO_LIBRARY})
    endif()
endif()
