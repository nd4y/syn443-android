"""Publish test outcomes through an allowlist, never raw device/system logs."""
from pathlib import Path
import argparse
import re
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parent.parent
CLASS = re.compile(r"io\.syn443\.[A-Za-z0-9_.$]+")
METHOD = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
from captive_portal_settings import CASE


def sanitize(doc):
    result = ET.Element('testsuite', name='SYN443 synthetic Android tests')
    counts = {'tests': 0, 'failures': 0, 'errors': 0, 'skipped': 0}
    seen = set()
    for case in doc.iter('testcase'):
        classname, name = case.get('classname', ''), case.get('name', '')
        if not CLASS.fullmatch(classname) or not METHOD.fullmatch(name):
            raise ValueError('Unexpected test identity; public evidence refused')
        identity = (classname, name)
        if identity in seen:
            raise ValueError('Duplicate test case')
        seen.add(identity)
        public = ET.SubElement(result, 'testcase', classname=classname, name=name)
        counts['tests'] += 1
        for tag, counter in (('failure', 'failures'), ('error', 'errors'), ('skipped', 'skipped')):
            if case.find(tag) is not None:
                ET.SubElement(public, tag, message='Details retained in Actions job log')
                counts[counter] += 1
    if not counts['tests']:
        raise ValueError('No actual test case evidence')
    result.attrib.update({key: str(value) for key, value in counts.items()})
    return result


def sanitize_portal(doc, api_level):
    if (api_level != '35' or doc.get('syn443ApiLevel') != '35'
            or doc.get('syn443Fixture') != 'captive-portal-localhost-v1'
            or [(case.get('classname'), case.get('name')) for case in doc.iter('testcase')] != [CASE]):
        raise ValueError('Unexpected API35 captive portal evidence')
    public = sanitize(doc)
    public.set('syn443ApiLevel', '35')
    public.set('syn443Fixture', 'captive-portal-localhost-v1')
    return public


def publish(root, api_level=None):
    files = sorted((root / 'app/build/outputs/androidTest-results').rglob('TEST-*.xml'))
    if not files:
        raise SystemExit('No Android JUnit reports')
    portal = root / 'app/build/outputs/androidTest-results/connected/TEST-captive-portal.xml'
    if any(file.name == portal.name and file != portal for file in files):
        raise ValueError('Unexpected captive portal evidence location')
    combined = ET.Element('testsuites')
    for file in files:
        if file == portal:
            continue
        combined.append(ET.parse(file).getroot())
    if any((case.get('classname'), case.get('name')) == CASE for case in combined.iter('testcase')):
        raise ValueError('Captive portal case escaped its separate report')
    public = sanitize(combined)
    out = root / 'public-evidence/emulator'
    out.mkdir(parents=True, exist_ok=True)
    ET.ElementTree(public).write(out / 'tests.xml', encoding='utf-8', xml_declaration=True)
    extra = out / 'captive-portal.xml'
    if portal in files:
        ET.ElementTree(sanitize_portal(ET.parse(portal).getroot(), api_level)).write(
            extra, encoding='utf-8', xml_declaration=True)
    else:
        extra.unlink(missing_ok=True)
    print('Public Android evidence: ' + public.attrib['tests'] + ' allowlisted test outcomes')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--api-level', choices=('29', '35', '37.0'))
    args = parser.parse_args()
    publish(ROOT, args.api_level)


if __name__ == '__main__':
    main()
