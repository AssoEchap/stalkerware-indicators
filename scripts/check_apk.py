import argparse
import hashlib
import os
import sys
from pathlib import Path

import yaml
import yara
from loguru import logger
from androguard.core import androconf
from androguard.core.apk import APK
from generate import get_indicators


def search(value: str, db: dict, getter: type) -> str:
    for app in db:
        for d in getter(app):
            if value.lower() == d.lower():
                return app["name"]
    return None


def check(iocs, rules, path, verbose=False):
    """
    Check an APK with given indicators
    Returns True/False, or None if nothing matched but the manifest is unreadable
    Without verbose, returns at the first match, so that an error in the rest of
    the APK cannot hide it
    """
    stalkerware = False
    m = hashlib.sha256()
    with open(path, 'rb') as f:
        data = f.read()
        m.update(data)
    res = search(m.hexdigest(), iocs, lambda x: x.get("sha256", []))
    if verbose:
        print("SHA256: {}".format(m.hexdigest()))
    if res:
        if not verbose:
            return True
        print("Known Stalkerware hash for {}".format(res))
        stalkerware = True
    else:
        if verbose:
            print("App hash not in the indicator database")

    apk = APK(path)
    res = search(apk.get_package(), iocs, lambda x: x.get("packages", []))
    if verbose:
        print("Package id: {}".format(apk.get_package()))
    if res:
        if not verbose:
            return True
        print("Known stalkerware package id for {}".format(res))
        stalkerware = True
    else:
        if verbose:
            print("Package id not in the indicators")

    if len(apk.get_certificates()) > 0:
        cert = apk.get_certificates()[0]
        sha1 = cert.sha1_fingerprint.replace(' ', '')
        if verbose:
            print("Certificate: {}".format(sha1))
        res = search(sha1, iocs, lambda x: x.get("certificates", []))
        if res:
            if not verbose:
                return True
            print("Known Stalkerware certificate for {}".format(res))
            stalkerware = True
        else:
            if verbose:
                print("Certificate not in the indicators")
    else:
        if verbose:
            print("No certificate in this APK")

    if rules:
        for dex in apk.get_all_dex():
            res = rules.match(data=dex)
            if len(res) > 0:
                if not verbose:
                    return True
                print("Matches yara rules {}".format(res[0]))
                stalkerware = True
            else:
                if verbose:
                    print("Does not match any yara rules")
    if not stalkerware and not apk.is_valid_APK():
        return None
    return stalkerware


def is_apk(path):
    with open(path, 'rb') as f:
        # androguard loads the whole file, so rule out other file types first
        if f.read(2) != b'PK':
            return False
    return androconf.is_android(path) == 'APK'


def check_folder(iocs, rules, folder):
    """
    Check every APK in a folder and its subfolders
    Returns the number of APKs checked, a list of the suspicious ones and a
    list of what could not be checked
    """
    checked = 0
    suspicious = []
    not_checked = []

    def report_unchecked(path, reason):
        name = os.path.relpath(path, folder)
        not_checked.append(name)
        print("{} : NOT CHECKED ({})".format(name, reason))

    for root, dirs, files in os.walk(folder, onerror=lambda e: report_unchecked(e.filename, repr(e))):
        for d in dirs:
            # os.walk does not enter linked folders
            if os.path.islink(os.path.join(root, d)):
                report_unchecked(os.path.join(root, d), "linked folder")

        for f in files:
            path = os.path.join(root, f)
            # Skip pipes and broken links, but not files that we have no access to
            if not os.path.isfile(path) and os.path.lexists(path):
                continue
            try:
                if not is_apk(path):
                    if f.lower().endswith(('.apk', '.apks', '.apkm', '.xapk')):
                        report_unchecked(path, "not a readable APK")
                    continue
                res = check(iocs, rules, path)
            except Exception as e:
                # A damaged file should not stop the scan of the others
                report_unchecked(path, repr(e))
                continue

            if res is None:
                report_unchecked(path, "no readable AndroidManifest.xml")
                continue
            checked += 1
            name = os.path.relpath(path, folder)
            if res:
                suspicious.append(name)
                print("{} : identified as {} stalkerware ({})".format(name, "", res))
            else:
                print("{} : OK".format(name))

    return checked, suspicious, not_checked


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description='Check an APK for known malicious indicators')
    parser.add_argument('APK', help='APK file or folder with APKs in it')
    args = parser.parse_args()

    # Disable androguard logging
    logger.disable("androguard")

    # A file name that cannot be printed should not stop the scan
    sys.stdout.reconfigure(errors='backslashreplace')

    indicator_path = Path(__file__).parent.parent.absolute()
    indicators = get_indicators(indicator_path)

    rules = yara.compile(os.path.join(indicator_path, 'rules.yar'))
    print("Loaded indicators for {} apps".format(len(indicators)))

    if os.path.isfile(args.APK):
        res = check(indicators, rules, args.APK, verbose=True)
    elif os.path.isdir(args.APK):
        checked, suspicious, not_checked = check_folder(indicators, rules, args.APK)

        print("\n")
        print("{} APKs checked".format(checked))
        if len(suspicious) > 0:
            print("{} suspicious applications identified:".format(len(suspicious)))
            for p in suspicious:
                print("- {}".format(p))
        elif checked > 0:
            print("No suspicious application identified")

        if len(not_checked) > 0:
            print("{} could not be checked:".format(len(not_checked)))
            for p in not_checked:
                print("- {}".format(p))
    else:
        print("This file does not exist")
