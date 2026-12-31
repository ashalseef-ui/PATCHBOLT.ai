namespace PatchBolt.Application;

public enum OsLifecycleStatus
{
    Supported,
    EndOfSupport,
    ExtendedSecurityUpdatesUnverified,
    SpecialLifecycleReview,
    Unknown
}

public sealed record OsLifecycleAssessment(
    OsLifecycleStatus Status, DateOnly? SupportEndDate, string Message);

public static class OsLifecycleRules
{
    public static OsLifecycleAssessment Assess(string? operatingSystem, string? build, DateOnly asOf)
    {
        if (string.IsNullOrWhiteSpace(operatingSystem))
            return Unknown("Operating system is not recorded.");
        var os = operatingSystem.Trim();

        if (Has(os, "Server"))
            return AssessServer(os, asOf);

        if (!int.TryParse(build, System.Globalization.NumberStyles.None,
                System.Globalization.CultureInfo.InvariantCulture, out var buildNumber))
            return Unknown("OS build is missing or unrecognized; lifecycle status cannot be determined.");

        if (Has(os, "LTSC") || Has(os, "LTSB"))
        {
            if (Has(os, "Windows 11") && buildNumber == 26100 && Has(os, "IoT") && Has(os, "LTSC"))
                return ByDate(new DateOnly(2034, 10, 10), asOf, "Windows 11 IoT Enterprise LTSC 2024");
            if (Has(os, "Windows 11") && buildNumber == 26100 && Has(os, "LTSC"))
                return ByDate(new DateOnly(2029, 10, 9), asOf, "Windows 11 Enterprise LTSC 2024");

            if (Has(os, "Windows 10") && Has(os, "IoT") && Has(os, "LTSC") &&
                Has(os, "2021") && buildNumber == 19044)
                return ByDate(new DateOnly(2032, 1, 13), asOf, "Windows 10 IoT Enterprise LTSC 2021");

            if (Has(os, "Windows 10") && Has(os, "Enterprise") && Has(os, "LTSC") &&
                Has(os, "2021") && buildNumber == 19044)
                return ByDate(new DateOnly(2027, 1, 12), asOf, "Windows 10 Enterprise LTSC 2021");

            if (Has(os, "Windows 10") && Has(os, "Enterprise") && Has(os, "LTSC") &&
                Has(os, "2019") && buildNumber == 17763)
                return ByDate(new DateOnly(2029, 1, 9), asOf, "Windows 10 Enterprise LTSC 2019");

            if (Has(os, "Windows 10") && Has(os, "Enterprise") && Has(os, "LTSB") &&
                Has(os, "2016") && buildNumber == 14393)
            {
                var esuEnd = new DateOnly(2029, 10, 9);
                if (asOf < new DateOnly(2026, 10, 13))
                    return ByDate(new DateOnly(2026, 10, 13), asOf, "Windows 10 Enterprise 2016 LTSB");
                if (asOf >= esuEnd)
                    return new OsLifecycleAssessment(OsLifecycleStatus.EndOfSupport, esuEnd,
                        "Windows 10 Enterprise 2016 LTSB ESU ended 2029-10-09; security updates are no longer available through that program.");
                return new OsLifecycleAssessment(OsLifecycleStatus.ExtendedSecurityUpdatesUnverified, esuEnd,
                    "Windows 10 Enterprise 2016 LTSB base support ended 2026-10-13. ESU may provide security updates through 2029-10-09, but enrollment and entitlement are not verified.");
            }

            return new OsLifecycleAssessment(OsLifecycleStatus.SpecialLifecycleReview, null,
                $"{os} uses a special LTSC/LTSB lifecycle or has a product/build mismatch. Verify the exact edition and Microsoft lifecycle record; no generic servicing date is assumed.");
        }

        var enterprise = Has(os, "Enterprise") || Has(os, "Education") || Has(os, "IoT");
        if (Has(os, "Windows 11"))
        {
            var end = buildNumber switch
            {
                22000 => enterprise ? new DateOnly(2024, 10, 8) : new DateOnly(2023, 10, 10),
                22621 => enterprise ? new DateOnly(2025, 10, 14) : new DateOnly(2024, 10, 8),
                22631 => enterprise ? new DateOnly(2026, 11, 10) : new DateOnly(2025, 11, 11),
                26100 => enterprise ? new DateOnly(2027, 10, 12) : new DateOnly(2026, 10, 13),
                26200 => enterprise ? new DateOnly(2028, 10, 10) : new DateOnly(2027, 10, 12),
                26300 => enterprise ? new DateOnly(2029, 10, 9) : new DateOnly(2028, 10, 10),
                28000 => enterprise ? new DateOnly(2029, 3, 13) : new DateOnly(2028, 3, 14),
                _ => (DateOnly?)null
            };
            return end.HasValue
                ? ByDate(end.Value, asOf, $"{os} (build {buildNumber})")
                : Unknown($"Windows 11 build {buildNumber} is not in the lifecycle rule set; verify the current Microsoft release-health record.");
        }

        if (Has(os, "Windows 10"))
        {
            if (buildNumber < 19045)
                return new OsLifecycleAssessment(OsLifecycleStatus.EndOfSupport, null,
                    $"Windows 10 build {buildNumber} predates the final 22H2 servicing baseline; treat it as out of support.");
            var baseEnd = new DateOnly(2025, 10, 14);
            if (asOf >= baseEnd)
                return new OsLifecycleAssessment(OsLifecycleStatus.ExtendedSecurityUpdatesUnverified, baseEnd,
                    "Windows 10 22H2 base support ended 2025-10-14. ESU enrollment and entitlement are not verified; do not assume security updates are available.");
            return ByDate(baseEnd, asOf, "Windows 10 22H2");
        }

        return Unknown("Operating system family is not covered by the current lifecycle rules.");
    }

    private static OsLifecycleAssessment AssessServer(string os, DateOnly asOf)
    {
        if (Has(os, "2003") || Has(os, "2008"))
            return new OsLifecycleAssessment(OsLifecycleStatus.EndOfSupport, null,
                $"{os} is out of support; no security updates are assumed.");
        if (Has(os, "2012"))
        {
            var extendedSupportEnd = new DateOnly(2023, 10, 10);
            var esuEnd = new DateOnly(2026, 10, 13);
            if (asOf < extendedSupportEnd)
                return ByDate(extendedSupportEnd, asOf, $"{os} Extended Support");
            if (asOf >= esuEnd)
                return new OsLifecycleAssessment(OsLifecycleStatus.EndOfSupport, esuEnd,
                    $"{os} ESU ended 2026-10-13; security updates are no longer available through that program.");
            return new OsLifecycleAssessment(OsLifecycleStatus.ExtendedSecurityUpdatesUnverified, esuEnd,
                $"{os} Extended Support ended 2023-10-10. ESU may provide security updates through 2026-10-13, but enrollment and entitlement are not verified.");
        }
        if (Has(os, "2016"))
        {
            var extendedSupportEnd = new DateOnly(2027, 1, 12);
            var esuEnd = new DateOnly(2030, 1, 8);
            if (asOf < extendedSupportEnd)
                return ByDate(extendedSupportEnd, asOf, $"{os} Extended Support");
            if (asOf >= esuEnd)
                return new OsLifecycleAssessment(OsLifecycleStatus.EndOfSupport, esuEnd,
                    $"{os} ESU ended 2030-01-08; security updates are no longer available through that program.");
            return new OsLifecycleAssessment(OsLifecycleStatus.ExtendedSecurityUpdatesUnverified, esuEnd,
                $"{os} Extended Support ended 2027-01-12. ESU may provide security updates through 2030-01-08, but enrollment and entitlement are not verified.");
        }
        if (Has(os, "2019"))
            return ByDate(new DateOnly(2029, 1, 9), asOf, $"{os} Extended Support");
        if (Has(os, "2022"))
            return ByDate(new DateOnly(2031, 10, 14), asOf, $"{os} Extended Support");
        if (Has(os, "2025"))
            return ByDate(new DateOnly(2034, 11, 14), asOf, $"{os} Extended Support");
        return Unknown($"No server lifecycle rule is configured for {os}.");
    }

    private static OsLifecycleAssessment ByDate(DateOnly end, DateOnly asOf, string product) =>
        asOf >= end
            ? new OsLifecycleAssessment(OsLifecycleStatus.EndOfSupport, end,
                $"{product} reached its published support end date ({end:yyyy-MM-dd}).")
            : new OsLifecycleAssessment(OsLifecycleStatus.Supported, end,
                $"{product} is within its published servicing lifecycle through {end:yyyy-MM-dd}.");

    private static OsLifecycleAssessment Unknown(string message) =>
        new(OsLifecycleStatus.Unknown, null, message);

    private static bool Has(string value, string token) =>
        value.Contains(token, StringComparison.OrdinalIgnoreCase);
}
