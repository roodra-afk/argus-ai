import { useRef, useState } from "react";
import {
    AlertCircle,
    FileCheck2,
    UploadCloud,
    X,
} from "lucide-react";

import AnalysisCard from "./AnalysisCard";
import AIChatCard from "./AIChatCard";

import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";

export default function UploadCard({
    analysis,
    setAnalysis,
    onAnalysisComplete,
    onNewAnalysis,
}) {
    const fileInputRef = useRef(null);

    const [selectedFile, setSelectedFile] = useState(null);
    const [loading, setLoading] = useState(false);
    const [dragActive, setDragActive] = useState(false);
    const [error, setError] = useState(null);

    function handleFile(file) {
        if (!file) return;

        setError(null);

        const allowedExtensions = [".exe", ".dll", ".sys"];
        const filename = file.name.toLowerCase();

        const isAllowed = allowedExtensions.some((extension) =>
            filename.endsWith(extension)
        );

        if (!isAllowed) {
            setSelectedFile(null);
            setError(
                "Unsupported file type. Please select a Windows PE file (.exe, .dll, or .sys)."
            );
            return;
        }

        setSelectedFile(file);
    }

    function handleDragOver(event) {
        event.preventDefault();
        event.stopPropagation();

        setDragActive(true);
    }

    function handleDragLeave(event) {
        event.preventDefault();
        event.stopPropagation();

        setDragActive(false);
    }

    function handleDrop(event) {
        event.preventDefault();
        event.stopPropagation();

        setDragActive(false);

        const file = event.dataTransfer.files?.[0];

        handleFile(file);
    }

    function clearError() {
        setError(null);
    }

    async function analyzeFile() {
        if (!selectedFile) return;

        setError(null);
        setLoading(true);

        const formData = new FormData();
        formData.append("file", selectedFile);

        try {
            const response = await fetch(
                "http://localhost:8000/api/v1/analysis/upload",
                {
                    method: "POST",
                    body: formData,
                }
            );

            if (!response.ok) {
                let message = "Failed to analyze the file.";

                try {
                    const errorData = await response.json();

                    if (typeof errorData.detail === "string") {
                        message = errorData.detail;
                    } else if (errorData.detail) {
                        message = JSON.stringify(errorData.detail);
                    }
                } catch {
                    // Backend did not return JSON.
                }

                throw new Error(message);
            }

            const data = await response.json();

            onNewAnalysis(data);
            onAnalysisComplete();
        } catch (error) {
            console.error(error);

            setError(
                error.message ||
                    "Unable to analyze the file. Please try again."
            );
        } finally {
            setLoading(false);
        }
    }

    return (
        <>
            <Card className="border border-slate-800 bg-slate-900 shadow-xl">
                <CardContent className="p-10">
                    <h2 className="text-2xl font-semibold text-white">
                        Upload Malware Sample
                    </h2>

                    <p className="mt-3 text-slate-400">
                        Upload a Windows PE executable for AI-powered static
                        malware analysis.
                    </p>

                    {error && (
                        <div className="mt-6 flex items-start gap-3 rounded-xl border border-red-500/30 bg-red-950/30 p-4">
                            <AlertCircle className="mt-0.5 h-5 w-5 shrink-0 text-red-400" />

                            <div className="min-w-0 flex-1">
                                <p className="text-sm font-semibold text-red-300">
                                    Analysis Error
                                </p>

                                <p className="mt-1 break-words text-sm leading-6 text-red-200/80">
                                    {error}
                                </p>
                            </div>

                            <button
                                type="button"
                                onClick={clearError}
                                className="shrink-0 rounded-md p-1 text-red-400 transition-colors hover:bg-red-500/10 hover:text-red-300"
                                aria-label="Dismiss error"
                            >
                                <X className="h-4 w-4" />
                            </button>
                        </div>
                    )}

                    <div
                        onClick={() => fileInputRef.current?.click()}
                        onDragOver={handleDragOver}
                        onDragEnter={handleDragOver}
                        onDragLeave={handleDragLeave}
                        onDrop={handleDrop}
                        className={`mt-8 cursor-pointer rounded-xl border-2 border-dashed p-12 text-center transition-all ${
                            dragActive
                                ? "border-blue-500 bg-blue-950/20"
                                : "border-slate-700 hover:border-blue-500"
                        }`}
                    >
                        {selectedFile ? (
                            <FileCheck2 className="mx-auto mb-5 h-12 w-12 text-emerald-400" />
                        ) : (
                            <UploadCloud
                                className={`mx-auto mb-5 h-12 w-12 ${
                                    dragActive
                                        ? "text-blue-400"
                                        : "text-slate-500"
                                }`}
                            />
                        )}

                        {dragActive ? (
                            <p className="text-lg font-medium text-blue-300">
                                Drop your sample here
                            </p>
                        ) : (
                            <p className="text-lg text-slate-300">
                                Drag & Drop an executable here
                            </p>
                        )}

                        {selectedFile ? (
                            <p className="mt-2 break-all text-sm text-emerald-400">
                                {selectedFile.name}
                            </p>
                        ) : (
                            <p className="mt-2 text-sm text-slate-500">
                                or click to browse
                            </p>
                        )}

                        <p className="mt-6 text-xs text-slate-500">
                            Supported formats: .exe • .dll • .sys
                        </p>
                    </div>

                    <input
                        ref={fileInputRef}
                        type="file"
                        accept=".exe,.dll,.sys"
                        hidden
                        onChange={(event) => {
                            const file = event.target.files?.[0];

                            handleFile(file);

                            event.target.value = "";
                        }}
                    />

                    <div className="mt-8">
                        <Button
                            className="w-full"
                            size="lg"
                            onClick={analyzeFile}
                            disabled={!selectedFile || loading}
                        >
                            {loading ? "Analyzing..." : "Analyze Sample"}
                        </Button>
                    </div>
                </CardContent>
            </Card>

            <AnalysisCard analysis={analysis} />

            {analysis && (
                <AIChatCard filename={analysis.filename} />
            )}
        </>
    );
}
