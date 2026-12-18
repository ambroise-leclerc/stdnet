// mbedTLS for the mbedTLS engine on RP2040 / RP2350 (#54): mbedTLS 3.6's defaults (which include TLS 1.3 and PSA
// crypto), less what a part without an operating system lacks: files, sockets, time, the platform's entropy.
#pragma once
#include "mbedtls/mbedtls_config.h"
#undef MBEDTLS_FS_IO
#undef MBEDTLS_NET_C
#undef MBEDTLS_TIMING_C
#undef MBEDTLS_HAVE_TIME
#undef MBEDTLS_HAVE_TIME_DATE
#undef MBEDTLS_PSA_ITS_FILE_C
#undef MBEDTLS_PSA_CRYPTO_STORAGE_C
#undef MBEDTLS_AESNI_C
#undef MBEDTLS_PADLOCK_C
#define MBEDTLS_NO_PLATFORM_ENTROPY
#define MBEDTLS_ENTROPY_HARDWARE_ALT
