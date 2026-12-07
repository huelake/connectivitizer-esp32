#!/bin/sh
# Behaviour tests of cz_agent.c (protocol 8.1 reconnecting, the 2^32 ms clock wrap, session replacement,
# JWKS on renewal, welcome.grantKeys, RATE_LIMITED, sessions across a lost signaling connection, the hybrid handshake
# and hybrid grants of protocol revision 2) against a scripted platform, with ASan and UBSan. Run from src/connectivitizer-esp32:
#   docker run --rm -v "$PWD":/czlib:ro -v "$PWD/host/test":/t gcc:13 sh /t/build.sh
# /czlib = the library (read-only), /t = this folder.
set -e
L=/czlib/src
B=/tmp/agent_test
mkdir -p $B
F="-std=c11 -O1 -g -D_POSIX_C_SOURCE=200809L -D_DEFAULT_SOURCE -DCZ_MAX_SESSIONS=1 -DCZ_SESSION_HEAP=73728u -DCZ_DIRECT_SESSION_HEAP=32768u -fsanitize=address,undefined -fno-omit-frame-pointer"
for v in monocypher uECC ikcp mlkem_native mldsa_native; do gcc $F -w -c $L/vendor/$v.c -o $B/$v.o; done
# The grants of the tests are signed as the control plane signs them: a second build of mldsa-native that signs.
gcc $F -w -DMLD_CONFIG_FILE='"test_mldsa_config.h"' -I/t -c $L/vendor/mldsa_native.c -o $B/test_mldsa.o
RENAME="-Dcz_http_request=real_cz_http_request -Dcz_ws_open=real_cz_ws_open -Dcz_ws_fd=real_cz_ws_fd -Dcz_ws_pending=real_cz_ws_pending -Dcz_ws_read=real_cz_ws_read -Dcz_ws_send=real_cz_ws_send -Dcz_ws_close=real_cz_ws_close"
gcc $F -Wall -Wextra -Wno-unused-parameter $RENAME -I$L -c $L/cz_net.c -o $B/cz_net.o
gcc $F -Wall -Wextra -Wno-unused-parameter -Wno-unused-function -I$L -I/t -o $B/agent_test /t/agent_test.c \
  $L/cz_grant.c $L/cz_json.c $L/cz_noise.c $L/cz_util.c $L/port/cz_port_common.c $B/cz_net.o $B/monocypher.o $B/uECC.o $B/ikcp.o \
  $B/mlkem_native.o $B/mldsa_native.o $B/test_mldsa.o
$B/agent_test
