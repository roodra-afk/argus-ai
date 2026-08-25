import {
    AlertTriangle,
    CheckCircle2,
    Code2,
    FileCode2,
    ShieldAlert,
    Link,
    Activity,
} from "lucide-react";

import { Card, CardContent } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";

export default function PEInfoCard({
    peInfo,
    mitreInfo,
    validationWarnings,
    stringInfo,
    entropyInfo,
}) {
    if (!peInfo) return null;

    const suspiciousApis = peInfo.suspicious_apis ?? [];
    const sections = peInfo.sections ?? [];
    const dlls = peInfo.dlls ?? [];

    const packer = peInfo.packer ?? {
        detected: false,
        import_count: 0,
        reasons: [],
    };

    const safePackerReasons = packer.reasons ?? [];
    const warnings = validationWarnings ?? [];
    const urls = stringInfo?.urls ?? [];

    const overallEntropy =
        typeof entropyInfo?.entropy === "number"
            ? entropyInfo.entropy
            : null;

    function getEntropyLevel(entropy) {
        if (typeof entropy !== "number") {
            return {
                label: "Unavailable",
                text: "text-slate-400",
                bar: "bg-slate-600",
            };
        }

        if (entropy >= 7.5) {
            return {
                label: "Very High",
                text: "text-red-400",
                bar: "bg-red-500",
            };
        }

        if (entropy >= 6.5) {
            return {
                label: "High",
                text: "text-yellow-400",
                bar: "bg-yellow-500",
            };
        }

        if (entropy >= 4) {
            return {
                label: "Normal",
                text: "text-blue-400",
                bar: "bg-blue-500",
            };
        }

        return {
            label: "Low",
            text: "text-emerald-400",
            bar: "bg-emerald-500",
        };
    }

    function getPermissionClass(enabled, type) {
        if (!enabled) {
            return "border-slate-800 bg-slate-950 text-slate-700";
        }

        if (type === "execute") {
            return "border-red-500/30 bg-red-950/40 text-red-300";
        }

        if (type === "write") {
            return "border-yellow-500/30 bg-yellow-950/40 text-yellow-300";
        }

        return "border-blue-500/30 bg-blue-950/40 text-blue-300";
    }

    return (
        <Card className="mt-8 border border-slate-800 bg-slate-900 shadow-xl">
            <CardContent className="p-0">
                {/* Header */}
                <div className="border-b border-slate-800 bg-slate-950/70 px-8 py-7">
                    <div className="flex items-center gap-3">
                        <FileCode2 className="h-6 w-6 text-purple-400" />

                        <div>
                            <p className="text-xs font-medium uppercase tracking-widest text-slate-500">
                                Static Analysis
                            </p>

                            <h2 className="mt-1 text-2xl font-bold text-white">
                                PE Information
                            </h2>
                        </div>
                    </div>
                </div>

                {/* PE Overview */}
                <div className="grid gap-px border-b border-slate-800 bg-slate-800 sm:grid-cols-2 lg:grid-cols-3">
                    <div className="bg-slate-900 p-6">
                        <p className="text-xs uppercase tracking-widest text-slate-500">
                            Architecture
                        </p>

                        <p className="mt-2 text-lg font-semibold text-white">
                            {peInfo.architecture ?? "Unavailable"}
                        </p>
                    </div>

                    <div className="bg-slate-900 p-6">
                        <p className="text-xs uppercase tracking-widest text-slate-500">
                            Sections
                        </p>

                        <p className="mt-2 text-lg font-semibold text-white">
                            {peInfo.section_count ?? sections.length}
                        </p>
                    </div>

                    <div className="bg-slate-900 p-6">
                        <p className="text-xs uppercase tracking-widest text-slate-500">
                            Entry Point
                        </p>

                        <p className="mt-2 font-mono text-sm text-slate-300">
                            {peInfo.entry_point ?? "Unavailable"}
                        </p>
                    </div>

                    <div className="bg-slate-900 p-6">
                        <p className="text-xs uppercase tracking-widest text-slate-500">
                            Imported Functions
                        </p>

                        <p className="mt-2 text-lg font-semibold text-white">
                            {packer.import_count ?? 0}
                        </p>
                    </div>

                    <div className="bg-slate-900 p-6">
                        <p className="text-xs uppercase tracking-widest text-slate-500">
                            Suspicious APIs
                        </p>

                        <p
                            className={`mt-2 text-lg font-semibold ${
                                suspiciousApis.length > 0
                                    ? "text-red-400"
                                    : "text-emerald-400"
                            }`}
                        >
                            {suspiciousApis.length}
                        </p>
                    </div>

                    <div className="bg-slate-900 p-6">
                        <p className="text-xs uppercase tracking-widest text-slate-500">
                            Packer Indicators
                        </p>

                        <p
                            className={`mt-2 font-semibold ${
                                packer.detected
                                    ? "text-red-400"
                                    : "text-emerald-400"
                            }`}
                        >
                            {packer.detected
                                ? "Indicators Found"
                                : "None Detected"}
                        </p>
                    </div>
                </div>

                <div className="space-y-10 p-8">
                    {/* Imported DLLs */}
                    {dlls.length > 0 && (
                        <section>
                            <div className="flex items-center gap-3">
                                <Code2 className="h-5 w-5 text-blue-400" />

                                <div>
                                    <h3 className="text-lg font-semibold text-white">
                                        Imported DLLs
                                    </h3>

                                    <p className="text-sm text-slate-500">
                                        Libraries referenced by the executable.
                                    </p>
                                </div>
                            </div>

                            <div className="mt-4 grid gap-2 sm:grid-cols-2 lg:grid-cols-4">
                                {dlls.map((dll, index) => (
                                    <div
                                        key={`${dll}-${index}`}
                                        className="rounded-lg border border-slate-800 bg-slate-950 px-4 py-3 font-mono text-xs text-slate-300"
                                    >
                                        {dll}
                                    </div>
                                ))}
                            </div>
                        </section>
                    )}

                    {/* Suspicious APIs */}
                    <section>
                        <div className="flex items-center gap-3">
                            <ShieldAlert className="h-5 w-5 text-red-400" />

                            <div>
                                <h3 className="text-lg font-semibold text-white">
                                    Suspicious APIs
                                </h3>

                                <p className="text-sm text-slate-500">
                                    APIs identified by the static analysis
                                    pipeline.
                                </p>
                            </div>
                        </div>

                        {suspiciousApis.length > 0 ? (
                            <div className="mt-4 flex flex-wrap gap-2">
                                {suspiciousApis.map((api, index) => (
                                    <Badge
                                        key={`${api}-${index}`}
                                        className="border border-red-500/30 bg-red-950/40 px-3 py-1.5 font-mono text-xs text-red-300 hover:bg-red-950/40"
                                    >
                                        {api}
                                    </Badge>
                                ))}
                            </div>
                        ) : (
                            <div className="mt-4 flex items-center gap-2 rounded-lg border border-emerald-500/20 bg-emerald-950/20 p-4 text-sm text-emerald-300">
                                <CheckCircle2 className="h-4 w-4" />
                                No suspicious APIs identified.
                            </div>
                        )}
                    </section>

                    {/* Packer Analysis */}
                    <section>
                        <div className="flex items-center gap-3">
                            {packer.detected ? (
                                <AlertTriangle className="h-5 w-5 text-red-400" />
                            ) : (
                                <CheckCircle2 className="h-5 w-5 text-emerald-400" />
                            )}

                            <div>
                                <h3 className="text-lg font-semibold text-white">
                                    Packer Analysis
                                </h3>

                                <p className="text-sm text-slate-500">
                                    Heuristic indicators associated with
                                    packing or obfuscation.
                                </p>
                            </div>
                        </div>

                        <div className="mt-4 rounded-xl border border-slate-800 bg-slate-950 p-5">
                            <div className="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
                                <div>
                                    <p className="text-xs uppercase tracking-widest text-slate-500">
                                        Assessment
                                    </p>

                                    <p
                                        className={`mt-1 font-semibold ${
                                            packer.detected
                                                ? "text-red-400"
                                                : "text-emerald-400"
                                        }`}
                                    >
                                        {packer.detected
                                            ? "Packer indicators detected"
                                            : "No packer indicators detected"}
                                    </p>
                                </div>

                                <div className="text-left sm:text-right">
                                    <p className="text-xs uppercase tracking-widest text-slate-500">
                                        Import Count
                                    </p>

                                    <p className="mt-1 font-mono text-lg text-white">
                                        {packer.import_count ?? 0}
                                    </p>
                                </div>
                            </div>

                            {safePackerReasons.length > 0 && (
                                <div className="mt-5 border-t border-slate-800 pt-5">
                                    <p className="text-xs uppercase tracking-widest text-slate-500">
                                        Detection Reasons
                                    </p>

                                    <ul className="mt-3 space-y-2">
                                        {safePackerReasons.map(
                                            (reason, index) => (
                                                <li
                                                    key={index}
                                                    className="flex gap-2 text-sm text-red-300"
                                                >
                                                    <span>•</span>
                                                    <span>{reason}</span>
                                                </li>
                                            )
                                        )}
                                    </ul>
                                </div>
                            )}
                        </div>
                    </section>

                    {/* Overall Entropy */}
                    {overallEntropy !== null && (
                        <section>
                            <div className="flex items-center gap-3">
                                <Activity className="h-5 w-5 text-cyan-400" />

                                <div>
                                    <h3 className="text-lg font-semibold text-white">
                                        Overall Entropy
                                    </h3>

                                    <p className="text-sm text-slate-500">
                                        Average entropy across the analyzed
                                        executable sections.
                                    </p>
                                </div>
                            </div>

                            <div className="mt-4 rounded-xl border border-slate-800 bg-slate-950 p-5">
                                <div className="flex items-center justify-between">
                                    <div>
                                        <p className="text-xs uppercase tracking-widest text-slate-500">
                                            Entropy
                                        </p>

                                        <p
                                            className={`mt-1 text-2xl font-bold ${
                                                getEntropyLevel(overallEntropy)
                                                    .text
                                            }`}
                                        >
                                            {overallEntropy.toFixed(2)}
                                        </p>
                                    </div>

                                    <div
                                        className={`text-sm font-semibold ${
                                            getEntropyLevel(overallEntropy)
                                                .text
                                        }`}
                                    >
                                        {
                                            getEntropyLevel(overallEntropy)
                                                .label
                                        }
                                    </div>
                                </div>

                                <div className="mt-4 h-2 overflow-hidden rounded-full bg-slate-800">
                                    <div
                                        className={`h-full rounded-full ${
                                            getEntropyLevel(overallEntropy).bar
                                        }`}
                                        style={{
                                            width: `${Math.min(
                                                (overallEntropy / 8) * 100,
                                                100
                                            )}%`,
                                        }}
                                    />
                                </div>

                                <div className="mt-2 flex justify-between text-xs text-slate-600">
                                    <span>0</span>
                                    <span>4</span>
                                    <span>8</span>
                                </div>
                            </div>
                        </section>
                    )}

                    {/* Section Analysis */}
                    <section>
                        <div>
                            <h3 className="text-lg font-semibold text-white">
                                Section Analysis
                            </h3>

                            <p className="mt-1 text-sm text-slate-500">
                                PE section structure, entropy and memory
                                permissions.
                            </p>
                        </div>

                        {sections.length > 0 ? (
                            <div className="mt-4 overflow-hidden rounded-xl border border-slate-800">
                                <div className="hidden grid-cols-[1.2fr_1fr_1fr_1.4fr] border-b border-slate-800 bg-slate-950 px-5 py-3 text-xs uppercase tracking-widest text-slate-500 md:grid">
                                    <span>Section</span>
                                    <span>Size</span>
                                    <span>Entropy</span>
                                    <span>Permissions</span>
                                </div>

                                <div className="divide-y divide-slate-800">
                                    {sections.map((section, index) => {
                                        const sectionEntropy =
                                            typeof section.entropy === "number"
                                                ? section.entropy
                                                : null;

                                        const entropy =
                                            getEntropyLevel(sectionEntropy);

                                        const permissions =
                                            section.permissions ?? {};

                                        const findings =
                                            section.findings ?? [];

                                        return (
                                            <div
                                                key={`${section.name ?? "section"}-${index}`}
                                                className="bg-slate-900 p-5 transition-colors hover:bg-slate-800/50"
                                            >
                                                <div className="grid gap-5 md:grid-cols-[1.2fr_1fr_1fr_1.4fr] md:items-center">
                                                    {/* Section */}
                                                    <div>
                                                        <p className="text-xs uppercase tracking-widest text-slate-600 md:hidden">
                                                            Section
                                                        </p>

                                                        <p className="mt-1 font-mono font-semibold text-white md:mt-0">
                                                            {section.name ??
                                                                "Unnamed"}
                                                        </p>

                                                        {findings.length > 0 && (
                                                            <div className="mt-2 flex items-center gap-1.5 text-xs text-yellow-400">
                                                                <AlertTriangle className="h-3.5 w-3.5" />

                                                                {findings.join(
                                                                    ", "
                                                                )}
                                                            </div>
                                                        )}
                                                    </div>

                                                    {/* Size */}
                                                    <div>
                                                        <p className="text-xs uppercase tracking-widest text-slate-600 md:hidden">
                                                            Size
                                                        </p>

                                                        <div className="mt-1 text-xs text-slate-400 md:mt-0">
                                                            <span>
                                                                Virtual:{" "}
                                                                <span className="font-mono text-slate-300">
                                                                    {section.virtual_size ??
                                                                        "N/A"}
                                                                </span>
                                                            </span>

                                                            <span className="mx-2 text-slate-700">
                                                                /
                                                            </span>

                                                            <span>
                                                                Raw:{" "}
                                                                <span className="font-mono text-slate-300">
                                                                    {section.raw_size ??
                                                                        "N/A"}
                                                                </span>
                                                            </span>
                                                        </div>
                                                    </div>

                                                    {/* Entropy */}
                                                    <div>
                                                        <div className="flex items-center justify-between">
                                                            <p className="text-xs uppercase tracking-widest text-slate-600 md:hidden">
                                                                Entropy
                                                            </p>

                                                            <span
                                                                className={`font-mono text-sm font-semibold ${entropy.text}`}
                                                            >
                                                                {sectionEntropy !==
                                                                null
                                                                    ? sectionEntropy.toFixed(
                                                                          2
                                                                      )
                                                                    : "N/A"}
                                                            </span>
                                                        </div>

                                                        {sectionEntropy !==
                                                            null && (
                                                            <div className="mt-2 h-1.5 overflow-hidden rounded-full bg-slate-800">
                                                                <div
                                                                    className={`h-full rounded-full ${entropy.bar}`}
                                                                    style={{
                                                                        width: `${Math.min(
                                                                            (sectionEntropy /
                                                                                8) *
                                                                                100,
                                                                            100
                                                                        )}%`,
                                                                    }}
                                                                />
                                                            </div>
                                                        )}

                                                        <p
                                                            className={`mt-1 text-xs ${entropy.text}`}
                                                        >
                                                            {entropy.label}
                                                        </p>
                                                    </div>

                                                    {/* Permissions */}
                                                    <div>
                                                        <p className="text-xs uppercase tracking-widest text-slate-600 md:hidden">
                                                            Permissions
                                                        </p>

                                                        <div className="mt-2 flex gap-2 md:mt-0">
                                                            <span
                                                                className={`rounded border px-2 py-1 font-mono text-xs ${getPermissionClass(
                                                                    Boolean(
                                                                        permissions.read
                                                                    ),
                                                                    "read"
                                                                )}`}
                                                            >
                                                                R
                                                            </span>

                                                            <span
                                                                className={`rounded border px-2 py-1 font-mono text-xs ${getPermissionClass(
                                                                    Boolean(
                                                                        permissions.write
                                                                    ),
                                                                    "write"
                                                                )}`}
                                                            >
                                                                W
                                                            </span>

                                                            <span
                                                                className={`rounded border px-2 py-1 font-mono text-xs ${getPermissionClass(
                                                                    Boolean(
                                                                        permissions.execute
                                                                    ),
                                                                    "execute"
                                                                )}`}
                                                            >
                                                                X
                                                            </span>
                                                        </div>
                                                    </div>
                                                </div>
                                            </div>
                                        );
                                    })}
                                </div>
                            </div>
                        ) : (
                            <div className="mt-4 rounded-lg border border-slate-800 bg-slate-950 p-4 text-sm text-slate-400">
                                No PE section information is available.
                            </div>
                        )}
                    </section>

                    {/* Validation Warnings */}
                    {warnings.length > 0 && (
                        <section>
                            <div className="flex items-center gap-3">
                                <AlertTriangle className="h-5 w-5 text-yellow-400" />

                                <div>
                                    <h3 className="text-lg font-semibold text-white">
                                        Validation Warnings
                                    </h3>

                                    <p className="text-sm text-slate-500">
                                        Warnings generated while validating the
                                        analyzed file.
                                    </p>
                                </div>
                            </div>

                            <div className="mt-4 space-y-2">
                                {warnings.map((warning, index) => (
                                    <div
                                        key={index}
                                        className="flex gap-3 rounded-lg border border-yellow-500/20 bg-yellow-950/20 p-4 text-sm text-yellow-300"
                                    >
                                        <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
                                        <span>{warning}</span>
                                    </div>
                                ))}
                            </div>
                        </section>
                    )}

                    {/* Extracted URLs */}
                    {urls.length > 0 && (
                        <section>
                            <div className="flex items-center gap-3">
                                <Link className="h-5 w-5 text-cyan-400" />

                                <div>
                                    <h3 className="text-lg font-semibold text-white">
                                        Extracted URLs
                                    </h3>

                                    <p className="text-sm text-slate-500">
                                        URLs discovered in the executable's
                                        static strings.
                                    </p>
                                </div>
                            </div>

                            <div className="mt-4 space-y-2">
                                {urls.map((url, index) => (
                                    <div
                                        key={`${url}-${index}`}
                                        className="break-all rounded-lg border border-slate-800 bg-slate-950 px-4 py-3 font-mono text-xs text-slate-300"
                                    >
                                        {url}
                                    </div>
                                ))}
                            </div>
                        </section>
                    )}

                    {/* MITRE ATT&CK */}
                    {mitreInfo && mitreInfo.length > 0 && (
                        <section>
                            <div className="flex items-center gap-3">
                                <ShieldAlert className="h-5 w-5 text-purple-400" />

                                <div>
                                    <h3 className="text-lg font-semibold text-white">
                                        MITRE ATT&CK
                                    </h3>

                                    <p className="text-sm text-slate-500">
                                        Techniques inferred from observed
                                        static indicators.
                                    </p>
                                </div>
                            </div>

                            <div className="mt-4 grid gap-4 lg:grid-cols-2">
                                {mitreInfo.map((technique, index) => {
                                    const evidence = technique.evidence ?? [];

                                    return (
                                        <div
                                            key={`${technique.technique ?? "technique"}-${index}`}
                                            className="rounded-xl border border-purple-500/20 bg-purple-950/10 p-5"
                                        >
                                            <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
                                                <div>
                                                    <span className="font-mono text-sm font-semibold text-purple-400">
                                                        {technique.technique ??
                                                            "Unknown"}
                                                    </span>

                                                    <h4 className="mt-1 text-base font-semibold text-white">
                                                        {technique.name ??
                                                            "Unknown Technique"}
                                                    </h4>
                                                </div>

                                                <span className="w-fit rounded-full border border-slate-700 bg-slate-950 px-2.5 py-1 text-xs text-slate-400">
                                                    {technique.confidence ??
                                                        "Unknown"}{" "}
                                                    confidence
                                                </span>
                                            </div>

                                            {evidence.length > 0 && (
                                                <div className="mt-5">
                                                    <p className="text-xs uppercase tracking-widest text-slate-600">
                                                        Evidence
                                                    </p>

                                                    <div className="mt-2 flex flex-wrap gap-2">
                                                        {evidence.map(
                                                            (
                                                                item,
                                                                evidenceIndex
                                                            ) => (
                                                                <span
                                                                    key={`${item}-${evidenceIndex}`}
                                                                    className="rounded-md border border-slate-800 bg-slate-950 px-2.5 py-1.5 font-mono text-xs text-slate-300"
                                                                >
                                                                    {item}
                                                                </span>
                                                            )
                                                        )}
                                                    </div>
                                                </div>
                                            )}
                                        </div>
                                    );
                                })}
                            </div>
                        </section>
                    )}
                </div>
            </CardContent>
        </Card>
    );
}
