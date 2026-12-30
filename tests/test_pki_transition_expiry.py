import email.utils
import importlib.util
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from datetime import timedelta


@unittest.skipUnless(shutil.which('openssl'), 'OpenSSL erforderlich')
class ExpiryTests(unittest.TestCase):
    def test_existing_chain_rounding_only(self):
        spec = importlib.util.spec_from_file_location(
            'transition', Path(__file__).resolve().parents[1] / 'bin/prepare-pki-transition.py')
        transition = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(transition)
        with tempfile.TemporaryDirectory() as temp:
            folder = Path(temp)

            def openssl(*args):
                return subprocess.check_output(['openssl', *map(str, args)], cwd=folder,
                                               stderr=subprocess.PIPE)

            openssl('req', '-new', '-x509', '-newkey', 'ec', '-pkeyopt',
                    'ec_paramgen_curve:prime256v1', '-nodes', '-keyout', 'root.key',
                    '-out', 'root.crt', '-days', '10', '-subj', '/CN=Test Root',
                    '-addext', 'basicConstraints=critical,CA:TRUE',
                    '-addext', 'keyUsage=critical,keyCertSign,cRLSign')
            end = openssl('x509', '-in', 'root.crt', '-noout', '-enddate').decode().strip().split('=', 1)[1]
            expiry = email.utils.parsedate_to_datetime(end)
            openssl('req', '-new', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1',
                    '-nodes', '-keyout', 'inter.key', '-out', 'inter.csr', '-subj', '/CN=Test Intermediate')
            (folder / 'index').touch()
            (folder / 'serial').write_text('01\n')
            (folder / 'issued').mkdir()
            (folder / 'ca.conf').write_text(
                '[ca]\ndefault_ca=issuer\n[issuer]\ndatabase=index\nserial=serial\n'
                'new_certs_dir=issued\ncertificate=root.crt\nprivate_key=root.key\n'
                'default_md=sha256\npolicy=policy\nx509_extensions=extensions\nunique_subject=no\n'
                '[policy]\ncommonName=supplied\n[extensions]\n'
                'basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n')
            for seconds in (1, 2):
                date = (expiry + timedelta(seconds=seconds)).strftime('%Y%m%d%H%M%SZ')
                openssl('ca', '-batch', '-config', 'ca.conf', '-in', 'inter.csr',
                        '-out', f'inter-{seconds}.crt', '-notext', '-enddate', date)
            root = folder / 'root.crt'
            transition.prepare(root, root, folder / 'inter-1.crt', folder / 'allowed')
            transition.verify(folder / 'allowed')
            with self.assertRaises(ValueError):
                transition.prepare(root, root, folder / 'inter-2.crt', folder / 'rejected')
