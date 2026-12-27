import functools
import os
import subprocess
import pathlib
import psutil
import time
from packaging.version import Version

key_exchanges_oqs = [
##### OQS_TEMPLATE_FRAGMENT_KEX_ALGS_START
    # post-quantum key exchanges
    'efrodo640aes','efrodo640shake','efrodo976aes','efrodo976shake','efrodo1344aes','efrodo1344shake','frodo640aes','frodo640shake','frodo976aes','frodo976shake','frodo1344aes','frodo1344shake','mlkem512','mlkem768','mlkem1024','bikel1','bikel3','bikel5','hqc1','hqc3','hqc5',
    # post-quantum + classical key exchanges
    'p256_efrodo640aes','x25519_efrodo640aes','p256_efrodo640shake','x25519_efrodo640shake','p384_efrodo976aes','x448_efrodo976aes','p384_efrodo976shake','x448_efrodo976shake','p521_efrodo1344aes','p521_efrodo1344shake','p256_frodo640aes','x25519_frodo640aes','p256_frodo640shake','x25519_frodo640shake','p384_frodo976aes','x448_frodo976aes','p384_frodo976shake','x448_frodo976shake','p521_frodo1344aes','p521_frodo1344shake','SecP256r1MLKEM512','x25519_mlkem512','bp256_mlkem512','p384_mlkem768','x448_mlkem768','bp384_mlkem768','X25519MLKEM768','SecP256r1MLKEM768','p521_mlkem1024','SecP384r1MLKEM1024','bp512_mlkem1024','p256_bikel1','x25519_bikel1','p384_bikel3','x448_bikel3','p521_bikel5','p256_hqc1','x25519_hqc1','p384_hqc3','x448_hqc3','p521_hqc5',
##### OQS_TEMPLATE_FRAGMENT_KEX_ALGS_END
]
signatures_oqs = [
    'ecdsap256', 'rsa3072',
##### OQS_TEMPLATE_FRAGMENT_SIG_ALGS_START
    # post-quantum signatures
    'mldsa44','mldsa65','mldsa87','falcon512','falconpadded512','falcon1024','falconpadded1024','mayo1','mayo2','mayo3','mayo5','crossrsdp128balanced','ov_ip_pkc','ov_ip_pkc_skc','snova1k','snova1b','snova1s','snova3k','snova3b','snova3s','snova5k','snova5b','snova5s','slhdsasha2128s','slhdsasha2128f','slhdsasha2192s','slhdsasha2192f','slhdsasha2256s','slhdsasha2256f','slhdsashake128s','slhdsashake128f','slhdsashake192s','slhdsashake192f','slhdsashake256s','slhdsashake256f','mqom3cat1gf16fastct','mqom3cat3gf16fastct','mqom3cat5gf16fastct','faest128f','faest192f','faest256f','sdith3l1gf2fast','sdith3l3gf2fast','sdith3l5gf2fast','sqisignp3243','sqisignp50027','sqisignp66417','qruov1q31l10shake','qruov3q31l10shake','qruov5q31l10shake',
    # post-quantum + classical signatures
    'p256_mldsa44','rsa3072_mldsa44','p384_mldsa65','p521_mldsa87','p256_falcon512','rsa3072_falcon512','p256_falconpadded512','rsa3072_falconpadded512','p521_falcon1024','p521_falconpadded1024','p256_mayo1','p256_mayo2','p384_mayo3','p521_mayo5','p256_ov_ip_pkc','p256_ov_ip_pkc_skc','p256_snova1k','p256_snova1b','p256_snova1s','p384_snova3k','p384_snova3b','p384_snova3s','p521_snova5k','p521_snova5b','p521_snova5s','p256_mqom3cat1gf16fastct','p384_mqom3cat3gf16fastct','p521_mqom3cat5gf16fastct','p256_faest128f','p384_faest192f','p521_faest256f','p256_sdith3l1gf2fast','p384_sdith3l3gf2fast','p521_sdith3l5gf2fast','p256_sqisignp3243','p384_sqisignp50027','p521_sqisignp66417','p256_qruov1q31l10shake','p384_qruov3q31l10shake','p521_qruov5q31l10shake',
    ##### OQS_TEMPLATE_FRAGMENT_SIG_ALGS_END
]

key_exchanges_ossl = [
##### OQS_TEMPLATE_FRAGMENT_OSSL_KEX_ALGS_START
                     'mlkem512',
                     'SecP256r1MLKEM512',
                     'mlkem768',
                     'X25519MLKEM768',
                     'SecP256r1MLKEM768',
                     'mlkem1024',
                     'SecP384r1MLKEM1024',
##### OQS_TEMPLATE_FRAGMENT_OSSL_KEX_ALGS_END
                     ]

signatures_ossl = [
##### OQS_TEMPLATE_FRAGMENT_OSSL_SIG_ALGS_START
                  'mldsa44',
                  'mldsa65',
                  'mldsa87',
                  'slhdsasha2128s',
                  'slhdsasha2128f',
                  'slhdsasha2192s',
                  'slhdsasha2192f',
                  'slhdsasha2256s',
                  'slhdsasha2256f',
                  'slhdsashake128s',
                  'slhdsashake128f',
                  'slhdsashake192s',
                  'slhdsashake192f',
                  'slhdsashake256s',
                  'slhdsashake256f',
##### OQS_TEMPLATE_FRAGMENT_OSSL_SIG_ALGS_END
                  ]

key_exchanges = [kex for kex in key_exchanges_oqs if kex not in key_exchanges_ossl]
signatures = [sig for sig in signatures_oqs if sig not in signatures_ossl]

def set_kex_sig(ossl):
    # Get OpenSSL version
    result = subprocess.run([ossl, "--version"], capture_output=True, text=True, check=True)
    ver_str = result.stdout.split()[1]
    if Version(ver_str) < Version("3.5.0"):
        key_exchanges = key_exchanges_oqs
        signatures = signatures_oqs


SERVER_START_ATTEMPTS = 10

# An OpenSSL server only considers the first 128 signature algorithms a client
# offers, and an explicit client list holds at most 62 (MAX_SIGALGS and
# TLS_MAX_SIGALGCNT in OpenSSL's ssl/t1_lib.c). While all algorithms fit, the
# client offers its default list. With more, it offers OpenSSL's own algorithms
# and a chunk of the provider's, so that the server still chooses among many.
MAX_SIGALGS = 128
MAX_CLIENT_SIGALGS = 62

@functools.lru_cache(maxsize=None)
def tls_sigalgs(ossl, config=None):
    """TLS signature algorithms available to a client, in the order it offers
    them by default; with config, using that OpenSSL configuration."""
    env = os.environ if config is None else dict(os.environ, OPENSSL_CONF=config)
    result = subprocess.run([ossl, 'list', '-tls-signature-algorithms'],
                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=env)
    lines = result.stdout.decode('utf-8').splitlines()
    if result.returncode != 0 or not lines:
        return ()
    return tuple(sigalg for sigalg in lines[0].split(':') if sigalg)

def sigalgs_args(ossl, sig_alg):
    """s_client arguments offering sig_alg to an OpenSSL server"""
    all_sigalgs = tls_sigalgs(ossl)
    # Without the provider configuration, only OpenSSL's own remain
    ossl_sigalgs = tls_sigalgs(ossl, os.devnull)
    provider_sigalgs = [sigalg for sigalg in all_sigalgs if sigalg not in ossl_sigalgs]
    # OpenSSL's own come first in the default list
    if len(all_sigalgs) <= MAX_SIGALGS or sig_alg not in provider_sigalgs:
        return []
    room = MAX_CLIENT_SIGALGS - len(ossl_sigalgs)
    assert room > 0, "No room for provider signature algorithms in a client list"
    first = provider_sigalgs.index(sig_alg) // room * room
    return ['-sigalgs', ':'.join(ossl_sigalgs + tuple(provider_sigalgs[first:first + room]))]

# Certificate chain size s_client accepts from a server: OpenSSL's default
# (SSL_MAX_CERT_LIST_DEFAULT), which s_client has no option to change
MAX_CERT_LIST = 1024 * 100

def cert_chain_size(ossl, test_artifacts_dir, sig_alg, filename_prefix):
    """Size of the TLS 1.3 Certificate message holding the server and the CA
    certificate, as s_server sends them"""
    # certificate_request_context and certificate_list lengths
    size = 4
    for cert in ('srv', 'CA'):
        der = subprocess.run([ossl, 'x509', '-outform', 'DER',
                              '-in', os.path.join(test_artifacts_dir, '{}_{}_{}.crt'.format(filename_prefix, sig_alg, cert))],
                             stdout=subprocess.PIPE, check=True).stdout
        # cert_data length, cert_data, empty extensions
        size += 3 + len(der) + 2
    return size

def all_pq_groups(first = 0):
    ag = ""
    half = len(key_exchanges)//2
    if (first == 0):
       kexs = key_exchanges[:half]
    else:
       kexs = key_exchanges[half:]

    for kex in kexs:
        if len(ag)==0:
           ag = kex 
        else:
           ag = ag + ":" + kex
    return ag

def run_subprocess(command, working_dir='.', expected_returncode=0, input=None, env=os.environ):
    """
    Helper function to run a shell command and report success/failure
    depending on the exit status of the shell command.
    """

    # Note we need to capture stdout/stderr from the subprocess,
    # then print it, which pytest will then capture and
    # buffer appropriately
    print(working_dir + " > " + " ".join(command))
    result = subprocess.run(
        command,
        input=input,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        cwd=working_dir,
        env=env
    )
    if result.returncode != expected_returncode:
        print(result.stdout.decode('utf-8'))
        assert False, "Got unexpected return code {}".format(result.returncode)
    return result.stdout.decode('utf-8')

def start_server(ossl, test_artifacts_dir, sig_alg, worker_id, first):
    command = [ossl, 's_server',
                      '-cert', os.path.join(test_artifacts_dir, '{}_{}_srv.crt'.format(worker_id, sig_alg)),
                      '-key', os.path.join(test_artifacts_dir, '{}_{}_srv.key'.format(worker_id, sig_alg)),
                      '-CAfile', os.path.join(test_artifacts_dir, '{}_{}_CA.crt'.format(worker_id, sig_alg)),
                      '-tls1_3',
                      '-quiet',
# add X25519 for baseline server test and all PQ KEMs for single PQ KEM tests:
                      '-groups', "x25519:"+all_pq_groups(first),
                      # On UNIX-like systems, binding to TCP port 0
                      # is a request to dynamically generate an unused
                      # port number.
                      # TODO: Check if Windows behaves similarly
                      '-accept', '0']

    print(" > " + " ".join(command))
    server = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    server_info = psutil.Process(server.pid)

    # Try SERVER_START_ATTEMPTS times to see
    # what port the server is bound to.
    server_start_attempt = 1
    while server_start_attempt <= SERVER_START_ATTEMPTS:
        if server_info.connections():
            break
        else:
            server_start_attempt += 1
            # be more lenient for slow CI servers
            time.sleep(1)
    server_port = str(server_info.connections()[0].laddr.port)

    # Check SERVER_START_ATTEMPTS times to see
    # if the server is responsive.
    server_start_attempt = 1
    while server_start_attempt <= SERVER_START_ATTEMPTS:
        result = subprocess.run([ossl, 's_client', *sigalgs_args(ossl, sig_alg), '-connect', 'localhost:{}'.format(server_port)],
                                input='Q'.encode(),
                                stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT)
        if result.returncode == 0:
            break
        else:
            server_start_attempt += 1
            # be more lenient for slow CI servers
            time.sleep(1)

    if server_start_attempt > SERVER_START_ATTEMPTS:
        raise Exception('Cannot start OpenSSL server')

    return server, server_port

def gen_keys(ossl, ossl_config, sig_alg, test_artifacts_dir, filename_prefix):
    pathlib.Path(test_artifacts_dir).mkdir(parents=True, exist_ok=True)
    if sig_alg == 'ecdsap256':
        run_subprocess([ossl, 'ecparam',
                              '-name', 'prime256v1',
                              '-out', os.path.join(test_artifacts_dir, '{}_prime256v1.pem'.format(filename_prefix))])
        run_subprocess([ossl, 'req', '-x509', '-new',
                                     '-newkey', 'ec:{}'.format(os.path.join(test_artifacts_dir, '{}_prime256v1.pem'.format(filename_prefix))),
                                     '-keyout', os.path.join(test_artifacts_dir, '{}_ecdsap256_CA.key'.format(filename_prefix)),
                                     '-out', os.path.join(test_artifacts_dir, '{}_ecdsap256_CA.crt'.format(filename_prefix)),
                                     '-nodes',
                                         '-subj', '/CN=oqstest_CA',
                                         '-days', '365',
                                     '-config', ossl_config])
        run_subprocess([ossl, 'req', '-new',
                                     '-newkey', 'ec:{}'.format(os.path.join(test_artifacts_dir, '{}_prime256v1.pem'.format(filename_prefix))),
                                     '-keyout', os.path.join(test_artifacts_dir, '{}_ecdsap256_srv.key'.format(filename_prefix)),
                                     '-out', os.path.join(test_artifacts_dir, '{}_ecdsap256_srv.csr'.format(filename_prefix)),
                                     '-nodes',
                                         '-subj', '/CN=oqstest_server',
                                     '-config', ossl_config])
    else:
        if sig_alg == 'rsa3072':
            ossl_sig_alg_arg = 'rsa:3072'
        else:
            ossl_sig_alg_arg = sig_alg
        run_subprocess([ossl, 'req', '-x509', '-new',
                                     '-newkey', ossl_sig_alg_arg,
                                     '-keyout', os.path.join(test_artifacts_dir, '{}_{}_CA.key'.format(filename_prefix, sig_alg)),
                                     '-out', os.path.join(test_artifacts_dir, '{}_{}_CA.crt'.format(filename_prefix, sig_alg)),
                                     '-nodes',
                                         '-subj', '/CN=oqstest_CA',
                                         '-days', '365',
                                     '-config', ossl_config])
        run_subprocess([ossl, 'req', '-new',
                              '-newkey', ossl_sig_alg_arg,
                              '-keyout', os.path.join(test_artifacts_dir, '{}_{}_srv.key'.format(filename_prefix, sig_alg)),
                              '-out', os.path.join(test_artifacts_dir, '{}_{}_srv.csr'.format(filename_prefix, sig_alg)),
                              '-nodes',
                                  '-subj', '/CN=oqstest_server',
                              '-config', ossl_config])

    run_subprocess([ossl, 'x509', '-req',
                                  '-in', os.path.join(test_artifacts_dir, '{}_{}_srv.csr'.format(filename_prefix, sig_alg)),
                                  '-out', os.path.join(test_artifacts_dir, '{}_{}_srv.crt'.format(filename_prefix, sig_alg)),
                                  '-CA', os.path.join(test_artifacts_dir, '{}_{}_CA.crt'.format(filename_prefix, sig_alg)),
                                  '-CAkey', os.path.join(test_artifacts_dir, '{}_{}_CA.key'.format(filename_prefix, sig_alg)),
                                  '-CAcreateserial',
                                  '-days', '365'])

    # also create pubkeys from certs for dgst verify tests:
    env = os.environ
    #env["OPENSSL_CONF"]=os.path.join("scripts", "openssl.cnf")
    #env["OPENSSL_MODULES"]=os.path.join("_build", "lib")
    run_subprocess([ossl, 'req',
                                  '-in', os.path.join(test_artifacts_dir, '{}_{}_srv.csr'.format(filename_prefix, sig_alg)),
                                  '-pubkey', '-out', os.path.join(test_artifacts_dir, '{}_{}_srv.pubk'.format(filename_prefix, sig_alg)) ],
                   env=env)
