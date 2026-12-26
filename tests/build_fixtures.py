"""Build two test metadata trees by hand: 'unsafe' with planted problems and decoys, and 'safe'.

Everything here is invented sample metadata. No real org or customer data is used.
Run: python3 tests/build_fixtures.py <out-dir>
"""
from __future__ import annotations

import os
import sys

NS = 'xmlns="http://soap.sforce.com/2006/04/metadata"'


def w(root: str, rel: str, text: str) -> None:
    path = os.path.join(root, rel)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text.strip() + "\n")


def profile(license_: str, perms=(), objs=(), fields=(), classes=(), flows=()) -> str:
    x = [f'<?xml version="1.0" encoding="UTF-8"?>\n<Profile {NS}>']
    for c, en in classes:
        x.append(f"<classAccesses><apexClass>{c}</apexClass><enabled>{str(en).lower()}</enabled></classAccesses>")
    x.append("<custom>true</custom>")
    for f, r, e in fields:
        x.append(f"<fieldPermissions><editable>{str(e).lower()}</editable><field>{f}</field><readable>{str(r).lower()}</readable></fieldPermissions>")
    for fl in flows:
        x.append(f"<flowAccesses><enabled>true</enabled><flow>{fl}</flow></flowAccesses>")
    for o, p in objs:
        keys = ("allowCreate", "allowDelete", "allowEdit", "allowRead", "modifyAllRecords", "viewAllRecords")
        body = "".join(f"<{k}>{'true' if k in p else 'false'}</{k}>" for k in keys)
        x.append(f"<objectPermissions>{body}<object>{o}</object></objectPermissions>")
    x.append(f"<userLicense>{license_}</userLicense>")
    for perm in perms:
        x.append(f"<userPermissions><enabled>true</enabled><name>{perm}</name></userPermissions>")
    x.append("</Profile>")
    return "\n".join(x)


def obj(model: str) -> str:
    return f'<?xml version="1.0" encoding="UTF-8"?>\n<CustomObject {NS}><externalSharingModel>{model}</externalSharingModel><sharingModel>Private</sharingModel></CustomObject>'


def _xml_bool(v: bool) -> str:
    return str(v).lower()


def network(member_vis: bool, self_reg: bool, files: bool) -> str:
    return (f'<?xml version="1.0" encoding="UTF-8"?>\n<Network {NS}><enableGuestChatter>false</enableGuestChatter>'
            f"<enableGuestFileAccess>{_xml_bool(files)}</enableGuestFileAccess><enableGuestMemberVisibility>{_xml_bool(member_vis)}</enableGuestMemberVisibility>"
            f"<selfRegistration>{_xml_bool(self_reg)}</selfRegistration><status>Live</status></Network>")


def sharing(portal: bool, community: bool, secure_guest: bool = True) -> str:
    return (f'<?xml version="1.0" encoding="UTF-8"?>\n<SharingSettings {NS}><enableCommunityUserVisibility>{_xml_bool(community)}</enableCommunityUserVisibility>'
            f"<enablePortalUserVisibility>{_xml_bool(portal)}</enablePortalUserVisibility>"
            f"<enableSecureGuestAccess>{_xml_bool(secure_guest)}</enableSecureGuestAccess></SharingSettings>")


PUBLIC_ONLY = [("Public__c", "equals", "True")]


def guest_rule(name: str, items=(), boolean_filter: str = "") -> str:
    """One sharingGuestRules element. items: (field, operation, value) criteria in order."""
    crit = "".join(f"<criteriaItems><field>{f}</field><operation>{op}</operation><value>{v}</value></criteriaItems>"
                   for f, op, v in items)
    bf = f"<booleanFilter>{boolean_filter}</booleanFilter>" if boolean_filter else ""
    return (f"<sharingGuestRules><fullName>{name}</fullName><accessLevel>Read</accessLevel>{bf}"
            f"<label>{name}</label><sharedTo><guestUser>Site</guestUser></sharedTo>{crit}"
            "<includeHVUOwnedRecords>false</includeHVUOwnedRecords></sharingGuestRules>")


def sharing_rules(*rules: str) -> str:
    return f'<?xml version="1.0" encoding="UTF-8"?>\n<SharingRules {NS}>{"".join(rules)}</SharingRules>'


def flow(mode: str, inputs=(), record_elements=()) -> str:
    """inputs: input variable names. record_elements: (kind, name, object, filter_ref, assigned_ref) where
    kind is recordLookups / recordUpdates / recordDeletes, filter_ref is the variable the Id filter uses and
    assigned_ref (may be empty) is a variable written into a field, which does not choose the target."""
    variables = "".join(f"<variables><name>{v}</name><dataType>String</dataType><isCollection>false</isCollection>"
                        f"<isInput>true</isInput><isOutput>false</isOutput></variables>" for v in inputs)
    elements = "".join(
        f"<{kind}><name>{name}</name><filters><field>Id</field><operator>EqualTo</operator>"
        f"<value><elementReference>{ref}</elementReference></value></filters>"
        + (f"<inputAssignments><field>Description</field><value><elementReference>{assigned}</elementReference>"
           f"</value></inputAssignments>" if assigned else "")
        + f"<object>{obj}</object></{kind}>"
        for kind, name, obj, ref, assigned in record_elements)
    return (f'<?xml version="1.0" encoding="UTF-8"?>\n<Flow {NS}><label>x</label><processType>Flow</processType>'
            f"{elements}<runInMode>{mode}</runInMode>{variables}</Flow>")


GUEST = "Guest User License"
D = "force-app/main/default"


def build_unsafe(root: str) -> None:
    w(root, f"{D}/profiles/Portal Profile.profile-meta.xml", profile(
        GUEST,
        perms=["ApiEnabled", "ViewAllUsers"],                                   # G01, G10
        objs=[("Contact", {"allowRead", "allowEdit"}),                          # G02 高
              ("Case", {"allowRead", "allowCreate"}),                           # G02 情報
              ("Event__c", {"allowRead"})],
        fields=[("Contact.Email", True, False), ("Contact.Birthdate", True, False),  # G05
                ("Contact.LastName", True, False),                              # decoy: not sensitive
                ("Account.Phone", True, False)],                                # decoy: no Account object read
        classes=[("PortalController", True), ("HelperNoSharing", True), ("SafeController", True),
                 ("NotGranted", False)],
        flows=["Guest_Update_Flow", "Guest_Edit_By_Id_Flow", "Guest_With_Sharing_Flow", "Guest_Fixed_Target_Flow",
               "Guest_Default_Flow"]))
    # decoy: internal profile with strong permissions must not be reported
    w(root, f"{D}/profiles/Admin.profile-meta.xml", profile(
        "Salesforce", perms=["ApiEnabled", "ViewAllData", "ModifyAllData"],
        objs=[("Contact", {"allowRead", "allowEdit", "allowDelete", "viewAllRecords"})],
        fields=[("Contact.Email", True, True)]))
    w(root, f"{D}/objects/Account/Account.object-meta.xml", obj("Read"))       # G03 情報
    w(root, f"{D}/objects/Line__c/Line__c.object-meta.xml", obj("ControlledByParent"))  # decoy: follows parent
    w(root, f"{D}/objects/Event__c/Event__c.object-meta.xml", obj("Private"))  # decoy
    w(root, f"{D}/sharingRules/Event__c.sharingRules-meta.xml",
      sharing_rules(guest_rule("All_Events_For_Guests")))                                         # G04 高: no criteria, guest reads Event__c
    w(root, f"{D}/sharingRules/Account.sharingRules-meta.xml", sharing_rules(
        guest_rule("All_Accounts_Name_Not_Blank", [("Name", "notEqual", "")]),                     # G04 中: matches every record, no Account read
        guest_rule("Accounts_Name_Or_Public", [("Name", "notEqual", ""), *PUBLIC_ONLY], "1 OR 2"),  # G04 中: OR with match-all
        guest_rule("Accounts_Name_And_Public", [("Name", "notEqual", ""), *PUBLIC_ONLY], "1 AND 2"),  # G04 情報: narrowed
        guest_rule("Accounts_With_Description", [("Description", "notEqual", "")])))               # G04 情報: optional field
    w(root, f"{D}/networks/Portal.network-meta.xml", network(True, True, False))  # G08 中 + 情報
    w(root, f"{D}/settings/Sharing.settings-meta.xml", sharing(True, True, secure_guest=False))  # G09 x2; decoy: secure guest access has no effect since API 50.0
    w(root, f"{D}/flows/Guest_Update_Flow.flow-meta.xml", flow("SystemModeWithoutSharing"))  # G07
    w(root, f"{D}/flows/Guest_Edit_By_Id_Flow.flow-meta.xml", flow(
        "SystemModeWithoutSharing", inputs=["recordId", "newPhone"],
        record_elements=[("recordUpdates", "Update_Phone", "Account", "recordId", "newPhone")]))  # G07 高
    w(root, f"{D}/flows/Guest_Fixed_Target_Flow.flow-meta.xml", flow(
        "SystemModeWithoutSharing", inputs=["note"],
        record_elements=[("recordUpdates", "Save_Note", "Account", "settingsAccountId", "note")]))  # G07 中: input is only the value
    w(root, f"{D}/flows/Guest_With_Sharing_Flow.flow-meta.xml", flow(
        "SystemModeWithSharing", inputs=["recordId"],
        record_elements=[("recordUpdates", "Update_Own", "Account", "recordId", "")]))            # G07 中: ignores object and field access
    w(root, f"{D}/flows/Guest_Default_Flow.flow-meta.xml", flow(
        "DefaultMode", inputs=["recordId"],
        record_elements=[("recordUpdates", "Update_As_User", "Account", "recordId", "")]))        # decoy: runs as the guest
    w(root, f"{D}/classes/PortalController.cls", """
public without sharing class PortalController {
    @AuraEnabled(cacheable=true)
    public static Contact getContact(Id recordId) {
        return [SELECT Id, Email FROM Contact WHERE Id = :recordId];
    }
}""")  # G06 高
    w(root, f"{D}/classes/HelperNoSharing.cls", """
public class HelperNoSharing {
    @AuraEnabled
    public static List<Case> listOpen() { return [SELECT Id FROM Case WHERE IsClosed = false]; }
}""")  # G06 中
    w(root, f"{D}/classes/SafeController.cls", """
// this used to be a without sharing class
public with sharing class SafeController {
    @AuraEnabled
    public static Contact getMine(Id recordId) {
        return [SELECT Id FROM Contact WHERE Id = :recordId WITH USER_MODE];
    }
}""")  # decoy
    w(root, f"{D}/classes/NotGranted.cls", """
public without sharing class NotGranted {
    @AuraEnabled public static Contact get(Id recordId) { return [SELECT Id FROM Contact WHERE Id = :recordId]; }
}""")  # decoy: class access disabled for guest


def build_no_guest(root: str) -> None:
    """A tree without a guest profile: the checker cannot judge guest access and must say so."""
    w(root, f"{D}/profiles/Admin.profile-meta.xml", profile("Salesforce", perms=["ApiEnabled"]))
    w(root, f"{D}/objects/Account/Account.object-meta.xml", obj("Private"))


def build_safe(root: str) -> None:
    w(root, f"{D}/profiles/Portal Profile.profile-meta.xml", profile(
        GUEST, objs=[("Event__c", {"allowRead"})], fields=[("Event__c.Title__c", True, False)],
        classes=[("EventController", True)], flows=["Event_Flow"]))
    w(root, f"{D}/objects/Event__c/Event__c.object-meta.xml", obj("Private"))
    w(root, f"{D}/objects/Account/Account.object-meta.xml", obj("Private"))
    w(root, f"{D}/sharingRules/Event__c.sharingRules-meta.xml",
      sharing_rules(guest_rule("Public_Events", PUBLIC_ONLY)))                                      # 情報 only
    w(root, f"{D}/networks/Portal.network-meta.xml", network(False, False, False))
    w(root, f"{D}/settings/Sharing.settings-meta.xml", sharing(False, False))
    w(root, f"{D}/flows/Event_Flow.flow-meta.xml", flow("DefaultMode"))
    w(root, f"{D}/classes/EventController.cls", """
public with sharing class EventController {
    @AuraEnabled(cacheable=true)
    public static List<Event__c> listEvents() { return [SELECT Id, Title__c FROM Event__c WITH USER_MODE]; }
}""")


if __name__ == "__main__":
    out = sys.argv[1]
    build_unsafe(os.path.join(out, "unsafe"))
    build_safe(os.path.join(out, "safe"))
    print("built", out)
