export default function ThreatPanels({ alerts, netAlerts, threatAlerts, aiStatus, aiAlerts }) {
  return (
    <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-6">
      {/* File Security */}
      <div className="bg-gray-800 p-6 rounded-xl border border-gray-700 h-[350px] flex flex-col">
        <h3 className="text-gray-400 text-sm font-medium mb-4 uppercase tracking-wider flex items-center justify-between">
          File Security
          {alerts.length > 0 && <span className="w-2 h-2 rounded-full bg-red-500 animate-pulse shadow-[0_0_8px_rgba(239,68,68,0.8)]"></span>}
        </h3>
        <div className="flex-1 overflow-y-auto space-y-3 pr-1 scrollbar-thin">
          {alerts.length === 0 ? (
            <div className="h-full flex items-center justify-center text-gray-500 text-sm">No suspicious files detected</div>
          ) : alerts.map(a => (
            <div key={a.id} className={`p-3 rounded border ${a.type === 'critical' ? 'border-red-500/50 bg-red-500/10' : 'border-yellow-500/50 bg-yellow-500/10'}`}>
              <div className="flex items-start gap-3">
                <div className="text-lg">{a.type === 'critical' ? '🚨' : '⚠️'}</div>
                <div className="flex-1 min-w-0">
                  <h4 className={`font-semibold text-sm ${a.type === 'critical' ? 'text-red-400' : 'text-yellow-400'}`}>{a.title}</h4>
                  <p className="text-white font-medium text-sm mt-1 truncate" title={a.file}>{a.file}</p>
                  <p className="text-gray-400 text-xs mt-1 truncate" title={a.path}>{a.path}</p>
                  <p className="text-gray-500 text-xs mt-1">{a.time}</p>
                </div>
              </div>
            </div>
          ))}
        </div>
      </div>

      {/* Network Threat */}
      <div className="bg-gray-800 p-6 rounded-xl border border-gray-700 h-[350px] flex flex-col">
        <h3 className="text-gray-400 text-sm font-medium mb-4 uppercase tracking-wider flex items-center justify-between">
          Network Threat
          <div className="flex items-center gap-2">
            <span className="text-xs text-blue-400">Monitoring</span>
            <span className="w-2 h-2 rounded-full bg-blue-500 animate-pulse shadow-[0_0_8px_rgba(59,130,246,0.8)]"></span>
          </div>
        </h3>
        <div className="flex-1 overflow-y-auto space-y-3 pr-1 scrollbar-thin">
          {netAlerts.length === 0 ? (
            <div className="h-full flex items-center justify-center text-gray-500 text-sm">No suspicious connections</div>
          ) : netAlerts.map(a => (
            <div key={a.id} className={`p-3 rounded border ${a.type === 'critical' ? 'border-red-500/70 bg-red-500/20' : 'border-red-500/30 bg-red-500/10'}`}>
              <div className="flex items-start gap-3">
                <div className="text-lg">🌐</div>
                <div className="flex-1 min-w-0">
                  <h4 className="font-semibold text-sm text-red-400">{a.title}</h4>
                  <p className="text-white font-medium text-sm mt-1">IP: {a.ip}</p>
                  <p className="text-gray-400 text-xs mt-1">Port: <span className="text-orange-400 font-bold">{a.port}</span> | {a.status}</p>
                  <p className="text-gray-500 text-xs mt-1">{a.time}</p>
                </div>
              </div>
            </div>
          ))}
        </div>
      </div>

      {/* Threat Intel */}
      <div className="bg-gray-800 p-6 rounded-xl border border-gray-700 h-[350px] flex flex-col">
        <h3 className="text-gray-400 text-sm font-medium mb-4 uppercase tracking-wider flex items-center justify-between" title="Checked against public threat databases">
          Threat Intel
          <div className="flex items-center gap-2">
            <span className="text-xs text-purple-400">Scanners</span>
            <span className="w-2 h-2 rounded-full bg-purple-500 animate-pulse shadow-[0_0_8px_rgba(168,85,247,0.8)]"></span>
          </div>
        </h3>
        <div className="flex-1 overflow-y-auto space-y-3 pr-1 scrollbar-thin">
          {threatAlerts.length === 0 ? (
            <div className="h-full flex items-center justify-center text-gray-500 text-sm">No active threat reports</div>
          ) : threatAlerts.map((a, i) => {
            let bc = "bg-green-500/20 text-green-400 border-green-500/50";
            let label = "Safe";
            if (a.source === "danger") { bc = "bg-red-500/20 text-red-400 border-red-500/50"; label = "Danger"; }
            else if (a.source === "suspicious") { bc = "bg-yellow-500/20 text-yellow-400 border-yellow-500/50"; label = "Suspicious"; }
            else if (["error","timeout","skipped"].includes(a.source)) { bc = "bg-gray-500/20 text-gray-400 border-gray-500/50"; label = "Skipped"; }
            return (
              <div key={a.ip + '_' + i} className={`p-3 rounded border ${bc}`}>
                <div className="flex items-start gap-3">
                  <div className="text-lg mt-1">{a.source === 'danger' ? '🛡️' : '🌍'}</div>
                  <div className="flex-1 min-w-0">
                    <div className="flex justify-between items-start">
                      <h4 className="font-semibold text-sm truncate">{a.ip}</h4>
                      <span className="text-xs font-bold uppercase px-2 py-0.5 rounded border border-current opacity-80 ml-2 shrink-0">{label}</span>
                    </div>
                    <div className="grid grid-cols-2 gap-1 mt-2">
                      <p className="text-gray-400 text-xs">Country: <span className="text-white">{a.country ?? 'N/A'}</span></p>
                      <p className="text-gray-400 text-xs">Abuse: <span className="text-white">{a.abuse_score ?? 0}</span></p>
                      <p className="text-gray-400 text-xs">Reports: <span className="text-white">{a.reports ?? 0}</span></p>
                      <p className="text-gray-400 text-xs">Malicious: <span className="text-white">{a.malicious ? 'Yes' : 'No'}</span></p>
                    </div>
                  </div>
                </div>
              </div>
            );
          })}
        </div>
      </div>

      {/* AI Behavior Analysis */}
      <div className="bg-gray-800/80 p-6 rounded-xl border border-fuchsia-900/50 h-[350px] flex flex-col relative overflow-hidden group">
        <div className="absolute inset-0 bg-fuchsia-500/5 opacity-0 group-hover:opacity-100 transition-opacity pointer-events-none"></div>
        <h3 className="text-fuchsia-400 text-sm font-medium mb-4 uppercase tracking-wider flex items-center justify-between z-10">
          AI Behavior Analysis
          <div className="flex items-center gap-2">
            <span className="text-xs text-fuchsia-400">
              {aiStatus.trained ? "Model Active" : `Learning (${aiStatus.samples ?? 0}/30)`}
            </span>
            <span className={`w-2 h-2 rounded-full bg-fuchsia-500 shadow-[0_0_10px_rgba(217,70,239,0.8)] ${aiStatus.trained ? 'animate-pulse' : 'animate-bounce'}`}></span>
          </div>
        </h3>
        <div className="flex-1 overflow-y-auto space-y-3 pr-1 scrollbar-thin z-10">
          {!aiStatus.trained ? (
            <div className="h-full flex flex-col items-center justify-center text-fuchsia-500/60 text-sm text-center">
              <div className="mb-3 text-3xl animate-pulse">🧠</div>
              <p>Learning normal system behavior...</p>
              <div className="w-full bg-gray-700 h-1.5 rounded-full mt-4 overflow-hidden">
                <div className="bg-fuchsia-500 h-full transition-all duration-1000 ease-out" style={{ width: `${Math.min(100, ((aiStatus.samples ?? 0) / 30) * 100)}%` }}></div>
              </div>
            </div>
          ) : aiAlerts.length === 0 ? (
            <div className="h-full flex flex-col items-center justify-center text-fuchsia-500/60 text-sm text-center">
              <div className="mb-2 text-2xl">✨</div>
              <p>No behavioral anomalies detected</p>
            </div>
          ) : aiAlerts.map(a => (
            <div key={a.id} className="p-3 rounded-lg border border-fuchsia-500/60 bg-fuchsia-900/20 shadow-[0_0_15px_rgba(217,70,239,0.15)] relative overflow-hidden">
              <div className="absolute left-0 top-0 bottom-0 w-1 bg-fuchsia-500"></div>
              <div className="flex items-start gap-3 pl-2">
                <div className="text-xl">👾</div>
                <div className="flex-1 min-w-0">
                  <div className="flex justify-between items-start">
                    <h4 className="font-semibold text-sm text-fuchsia-300">{a.title}</h4>
                    <span className="text-[10px] font-bold px-1.5 py-0.5 rounded bg-fuchsia-500/20 text-fuchsia-200 ml-2 shrink-0">Score: {a.score}</span>
                  </div>
                  <p className="text-fuchsia-100 font-medium text-sm mt-1">{a.reason}</p>
                  <p className="text-fuchsia-400/60 text-xs mt-1">{a.time}</p>
                </div>
              </div>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
