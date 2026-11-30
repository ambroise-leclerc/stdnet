// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// The named module stdnet (#34): `import stdnet;` provides the same declarations as
// `#include <network>`.
//
// The headers are included in the global module fragment, then the public names are exported with
// using-declarations, as libc++ and MSVC build the std module. The configuration is the one of the
// build that produced the module (<stdnet/config_site.hpp>): named modules export no macro
// (P2465R3), so consumer -D options have no effect on it. Feature detection uses
// <stdnet/version.hpp> (macros, can be included next to the import) or stdnet::lib_* (exported).
// stdexec stays in the global module fragment until it provides its own module.
module;

#include <network>

export module stdnet;

export namespace stdnet {
// [net.features]
using stdnet::lib_as_expected;
using stdnet::lib_sockets;
using stdnet::lib_taps;
using stdnet::lib_task;
using stdnet::lib_tls;

// §3 errors
using stdnet::error;
using stdnet::make_error_code;
using stdnet::network_category;
using stdnet::network_category_impl;

// §4 buffers
using stdnet::buffer;
using stdnet::buffer_copy;
using stdnet::buffer_size;
using stdnet::const_buffer;
using stdnet::const_buffer_sequence;
using stdnet::mutable_buffer;
using stdnet::mutable_buffer_sequence;
using stdnet::operator+;

// §5 execution context, §6 timers
using stdnet::async_resume_after;
using stdnet::async_resume_at;
using stdnet::bound_scheduler;
using stdnet::io_context;
using stdnet::io_context_stats;
using stdnet::task;
using stdnet::task_context;

// §8 sockets and their senders
using stdnet::async_accept;
using stdnet::async_connect;
using stdnet::async_read;
using stdnet::async_read_some;
using stdnet::async_receive;
using stdnet::async_receive_from;
using stdnet::async_resolve;
using stdnet::async_send;
using stdnet::async_send_to;
using stdnet::async_wait;
using stdnet::async_write;
using stdnet::async_write_some;
using stdnet::basic_datagram_socket;
using stdnet::basic_socket;
using stdnet::basic_socket_acceptor;
using stdnet::basic_stream_socket;
using stdnet::socket_base;

// byte streams (tcp::socket, tls::stream, connection)
using stdnet::byte_stream;

// §9 connection layer (TAPS)
using stdnet::connection;
using stdnet::endpoint_specifier;
using stdnet::initiate;
using stdnet::listen;
using stdnet::listener;
using stdnet::local_endpoint;
using stdnet::local_endpoint_tag;
using stdnet::preconnection;
using stdnet::preference;
using stdnet::remote_endpoint;
using stdnet::remote_endpoint_tag;
using stdnet::security_parameters;
using stdnet::transport_properties;
using stdnet::transport_protocol;

// §3.2 adaptor
using stdnet::as_expected;
using stdnet::as_expected_t;
} // namespace stdnet

export namespace stdnet::ip {
using stdnet::ip::address;
using stdnet::ip::address_v4;
using stdnet::ip::address_v6;
using stdnet::ip::async_resolve;
using stdnet::ip::basic_endpoint;
using stdnet::ip::make_address;
using stdnet::ip::make_address_v4;
using stdnet::ip::make_address_v6;
using stdnet::ip::port_type;
using stdnet::ip::resolve;
using stdnet::ip::resolve_flags;
using stdnet::ip::resolve_results;
using stdnet::ip::scope_id_type;
using stdnet::ip::tcp;
using stdnet::ip::tcp_no_delay;
using stdnet::ip::udp;
using stdnet::ip::v6_only;
using stdnet::ip::operator|;
} // namespace stdnet::ip

// TLS (#33). In a profile without TLS the names stay declared and fail to compile when used.
export namespace stdnet::tls {
using stdnet::tls::async_handshake;
using stdnet::tls::async_shutdown;
using stdnet::tls::available;
using stdnet::tls::certificate;
using stdnet::tls::cipher_suite;
using stdnet::tls::client_authentication;
using stdnet::tls::credentials;
using stdnet::tls::errc;
using stdnet::tls::identity_challenge;
using stdnet::tls::make_error_code;
using stdnet::tls::name;
using stdnet::tls::named_group;
using stdnet::tls::named_identity;
using stdnet::tls::pre_shared_key;
using stdnet::tls::protocol_version;
using stdnet::tls::role;
using stdnet::tls::session_cache;
using stdnet::tls::signature_scheme;
using stdnet::tls::stream;
using stdnet::tls::system_trust_anchors;
using stdnet::tls::tls_category;
using stdnet::tls::trust_request;
using stdnet::tls::trust_verifier;
#if defined(STDNET_LIB_TLS)
using stdnet::tls::identity_request;
using stdnet::tls::async_receive;
using stdnet::tls::async_send;
using stdnet::tls::basic_builtin_engine;
using stdnet::tls::builtin_engine;
using stdnet::tls::default_engine;
using stdnet::tls::engine;
using stdnet::tls::engine_config;
using stdnet::tls::random_source;
using stdnet::tls::server_engine;
using stdnet::tls::system_random;
#if STDNET_TLS_ENGINE_ID == 2
using stdnet::tls::openssl_engine;
#elif STDNET_TLS_ENGINE_ID == 3
using stdnet::tls::mbedtls_engine;
#elif STDNET_TLS_ENGINE_ID == 4
using stdnet::tls::schannel_engine;
#endif
#endif
} // namespace stdnet::tls

// std::execution as seen through stdnet::ex: the names a program needs to drive stdnet senders.
// A program that needs more includes <execution> (or stdexec) itself.
export namespace stdnet::ex {
using stdnet::ex::connect;
using stdnet::ex::continues_on;
using stdnet::ex::counting_scope;
using stdnet::ex::get_env;
using stdnet::ex::get_stop_token;
using stdnet::ex::inplace_stop_source;
using stdnet::ex::inplace_stop_token;
using stdnet::ex::into_variant;
using stdnet::ex::just;
using stdnet::ex::just_error;
using stdnet::ex::just_stopped;
using stdnet::ex::let_error;
using stdnet::ex::let_stopped;
using stdnet::ex::let_value;
using stdnet::ex::receiver;
using stdnet::ex::receiver_t;
using stdnet::ex::run_loop;
using stdnet::ex::schedule;
using stdnet::ex::scheduler;
using stdnet::ex::sender;
using stdnet::ex::sender_t;
using stdnet::ex::set_error;
using stdnet::ex::set_stopped;
using stdnet::ex::set_value;
using stdnet::ex::spawn;
using stdnet::ex::start;
using stdnet::ex::starts_on;
using stdnet::ex::stopped_as_optional;
using stdnet::ex::sync_wait;
using stdnet::ex::then;
using stdnet::ex::upon_error;
using stdnet::ex::upon_stopped;
using stdnet::ex::when_all;
#if STDNET_USE_STDEXEC
using stdnet::ex::task;
#endif
} // namespace stdnet::ex

// Keep the formatter specializations reachable from importers: declarations of the global module
// fragment that nothing in the purview names may be discarded ([module.global.frag]).
namespace stdnet::detail_module {
using address_formatter = std::formatter<stdnet::ip::address>;
using tcp_endpoint_formatter = std::formatter<stdnet::ip::tcp::endpoint>;
using udp_endpoint_formatter = std::formatter<stdnet::ip::udp::endpoint>;
using error_code_enum = std::is_error_code_enum<stdnet::error>;
using tls_error_code_enum = std::is_error_code_enum<stdnet::tls::errc>;
} // namespace stdnet::detail_module
