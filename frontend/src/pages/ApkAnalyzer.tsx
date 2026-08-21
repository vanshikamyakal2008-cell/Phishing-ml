import React from 'react';
import { Smartphone, Upload, Info } from 'lucide-react';

export default function ApkAnalyzer() {
  return (
    <div className="max-w-xl mx-auto space-y-6 pt-10">
      <div className="p-8 rounded-xl glass-card border border-zinc-800/80 text-center space-y-4">
        <div className="w-12 h-12 rounded-full bg-zinc-900 border border-zinc-800 flex items-center justify-center mx-auto">
          <Smartphone className="w-6 h-6 text-zinc-500" />
        </div>
        
        <div className="space-y-2">
          <h2 className="text-sm font-bold uppercase tracking-wider text-zinc-300">APK Malicious App Analyzer</h2>
          <p className="text-xs text-zinc-500 max-w-sm mx-auto">
            Scan Android Package (APK) files for malicious packaging signatures, payload extensions, or abnormal permissions.
          </p>
        </div>

        {/* Upload Panel */}
        <div className="border border-dashed border-zinc-800 rounded-lg p-8 space-y-3 cursor-not-allowed bg-zinc-950/20">
          <Upload className="w-8 h-8 text-zinc-700 mx-auto" />
          <div className="text-xs text-zinc-500">Drag and drop APK file or select local folder</div>
          <button 
            type="button" 
            disabled 
            className="px-4 py-1.5 bg-zinc-800 text-zinc-600 rounded text-[10px] font-bold uppercase tracking-wider"
          >
            Choose APK
          </button>
        </div>

        <div className="p-4 rounded-lg bg-zinc-950/40 border border-zinc-900 flex items-start gap-2 text-left">
          <Info className="w-4 h-4 text-cyan-500 flex-shrink-0 mt-0.5" />
          <div className="space-y-1">
            <h4 className="text-[10px] font-bold text-cyan-400 uppercase tracking-widest">Static Analysis engine</h4>
            <p className="text-[9px] text-zinc-500 leading-relaxed">
              APK analysis engine coming soon. Future updates will incorporate DEX file decompilation and bytecode entropy checks.
            </p>
          </div>
        </div>
      </div>
    </div>
  );
}
