import Foundation
import Security

enum Identity {
    static func read(_ code: SecCode, id: String, developerID: Bool = false) throws -> String {
        // id is an exact, prevalidated selector or a fixed AtomHop identifier.
        guard !id.isEmpty, id.utf8.allSatisfy({ (65...90).contains($0) || (97...122).contains($0)
                || (48...57).contains($0) || $0 == 45 || $0 == 46 }) else { throw CaptureError.denied }
        var condition = "anchor apple generic and identifier \"\(id)\""
        if developerID { condition += " and certificate leaf[field.1.2.840.113635.100.6.1.13] exists" }
        var requirement: SecRequirement?
        var info: CFDictionary?
        var image: SecStaticCode?
        let flags = SecCSFlags(rawValue: 0)
        guard SecRequirementCreateWithString(condition as CFString, flags, &requirement) == errSecSuccess,
              let requirement, SecCodeCheckValidity(code, flags, requirement) == errSecSuccess,
              SecCodeCopyStaticCode(code, flags, &image) == errSecSuccess, let image,
              SecCodeCopySigningInformation(image, SecCSFlags(rawValue: kSecCSSigningInformation), &info) == errSecSuccess,
              let fields = info as? [String: Any], fields[kSecCodeInfoIdentifier as String] as? String == id,
              let team = fields[kSecCodeInfoTeamIdentifier as String] as? String, Selector.validTeam(team)
        else { throw CaptureError.denied }
        return team
    }

    static func current(_ id: String) throws -> String {
        var me: SecCode?
        guard SecCodeCopySelf(SecCSFlags(rawValue: 0), &me) == errSecSuccess, let me else { throw CaptureError.denied }
        return try read(me, id: id, developerID: true)
    }

    static func caller(_ attributes: [String: Any], id: String, developerID: Bool = false) throws -> String {
        var code: SecCode?
        guard SecCodeCopyGuestWithAttributes(nil, attributes as CFDictionary, SecCSFlags(rawValue: 0),
                                             &code) == errSecSuccess, let code else { throw CaptureError.denied }
        return try read(code, id: id, developerID: developerID)
    }
}
