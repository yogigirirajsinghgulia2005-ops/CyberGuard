export default function HistoryTab({ historyLogs, historyStats, isGenerating, onGenerateReport }) {
  const hs = historyStats || {};

  return (
    <div className="max-w-7xl mx-auto">
      <div className="flex flex-col sm:flex-row justify-between items-start sm:items-end mb-6 gap-4">
        <h2 className="text-2xl font-bold text-gray-200">Incident & Audit Logs</h2>
        <button 
          onClick={onGenerateReport}
          disabled={isGenerating}
          className={`bg-green-600 hover:bg-green-500 text-white px-6 py-2 rounded-lg font-bold transition-all shadow-[0_0_15px_rgba(34,197,94,0.3)] flex items-center gap-2 shrink-0 ${isGenerating ? 'opacity-70 cursor-not-allowed' : ''}`}
        >
          {isGenerating ? (
            <><span className="w-4 h-4 border-2 border-white border-t-transparent rounded-full animate-spin"></span> Generating...</>
          ) : (
            <>📄 Generate PDF Report</>
          )}
        </button>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-3 gap-6 mb-8">
        <div className="bg-gray-800 p-6 rounded-xl border border-gray-700">
          <h3 className="text-gray-400 text-sm font-medium mb-2 uppercase tracking-wider">Total Alerts Logged</h3>
          <div className="text-4xl font-bold text-gray-200">{hs.total_alerts ?? 0}</div>
        </div>
        <div className="bg-gray-800 p-6 rounded-xl border border-red-900/30">
          <h3 className="text-gray-400 text-sm font-medium mb-2 uppercase tracking-wider">Critical Threats</h3>
          <div className="text-4xl font-bold text-red-500">{hs.critical_threats ?? 0}</div>
        </div>
        <div className="bg-gray-800 p-6 rounded-xl border border-green-900/30">
          <h3 className="text-gray-400 text-sm font-medium mb-2 uppercase tracking-wider">Automated Actions</h3>
          <div className="text-4xl font-bold text-green-500">{hs.actions_taken ?? 0}</div>
        </div>
      </div>

      <div className="bg-gray-800 rounded-xl border border-gray-700 overflow-hidden">
        <div className="p-6 border-b border-gray-700 bg-gray-800/50">
          <h3 className="text-gray-300 font-medium uppercase tracking-wider">Timeline Feed</h3>
        </div>
        <div className="p-6 max-h-[600px] overflow-y-auto scrollbar-thin">
          {historyLogs.length === 0 ? (
            <div className="text-center text-gray-500 py-10">
              <div className="text-4xl mb-4">📭</div>
              <p>No security incidents recorded yet.</p>
            </div>
          ) : (
            <div className="space-y-6">
              {historyLogs.map((log, i) => {
                const isResolved = log.action && log.action !== 'none' && log.action !== 'pending_user';
                return (
                  <div key={log.time + '_' + i} className="flex gap-4 relative">
                    {i !== historyLogs.length - 1 && (
                      <div className="absolute top-8 bottom-[-24px] left-[15px] w-0.5 bg-gray-700"></div>
                    )}
                    <div className="z-10 mt-1 shrink-0">
                      {isResolved ? (
                        <div className="w-8 h-8 rounded-full bg-green-500/20 border border-green-500 flex items-center justify-center text-green-500 text-xs">✓</div>
                      ) : log.type === 'critical' ? (
                        <div className="w-8 h-8 rounded-full bg-red-500/20 border border-red-500 flex items-center justify-center text-red-500 text-xs">!</div>
                      ) : (
                        <div className="w-8 h-8 rounded-full bg-yellow-500/20 border border-yellow-500 flex items-center justify-center text-yellow-500 text-xs">i</div>
                      )}
                    </div>
                    <div className="flex-1 bg-gray-900 p-4 rounded-lg border border-gray-700">
                      <div className="flex justify-between items-start mb-2">
                        <h4 className="font-bold text-gray-200">{log.title}</h4>
                        <span className="text-gray-500 text-xs shrink-0 ml-2">{log.time}</span>
                      </div>
                      <p className="text-gray-400 text-sm mb-3 font-mono bg-black/30 p-2 rounded break-all">{log.details}</p>
                      <div className="flex flex-wrap gap-2">
                        <span className="text-xs uppercase bg-gray-800 px-2 py-1 rounded text-gray-400">SRC: {log.source}</span>
                        <span className={`text-xs uppercase px-2 py-1 rounded font-bold ${log.type === 'critical' ? 'bg-red-500/20 text-red-400' : 'bg-yellow-500/20 text-yellow-400'}`}>
                          {log.type}
                        </span>
                        <span className={`text-xs uppercase px-2 py-1 rounded font-bold ${isResolved ? 'bg-green-500/20 text-green-400' : 'bg-gray-700 text-gray-400'}`}>
                          ACTION: {log.action || 'NONE'}
                        </span>
                      </div>
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
