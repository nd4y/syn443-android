"""Check the exact hosted Online update result before publishing a clean copy."""
import os
from pathlib import Path
import xml.etree.ElementTree as ET

SUITE = dict(name='SYN443 enrolled native VPN', tests='1', failures='0', errors='0', skipped='0')
CASE = dict(classname='io.syn443.android.EnrolledVpn',
            name='enrolledOnlineUpgradePreservesIntentBindingAndSingleOwner')


def publish(directory):
    source = directory / 'online-upgrade.xml'
    if not 0 < source.stat().st_size <= 4096:
        raise ValueError('Invalid update report size')
    root = ET.parse(source).getroot()
    if (root.tag != 'testsuite' or root.attrib != SUITE or len(root) != 1 or root[0].tag != 'testcase'
            or root[0].attrib != CASE or len(root[0]) or any(s.strip() for s in root.itertext())):
        raise ValueError('Expected a single successful Online update')
    # Never copy a runner-provided string into a public artifact.
    clean = ET.Element('testsuite', SUITE)
    ET.SubElement(clean, 'testcase', CASE)
    with (directory / 'online-success.xml').open('xb') as output:
        ET.ElementTree(clean).write(output, encoding='utf-8', xml_declaration=True)


if __name__ == '__main__':
    publish(Path(os.environ['RUNNER_TEMP']) / 'upgrade-fixture')
