const getCpuColor = (cpu) => cpu > 80 ? 'text-red-500' : 'text-green-500';
const getRamColor = (ram) => ram > 85 ? 'text-orange-500' : 'text-green-500';

const formatUptime = (seconds) => {
  if (!seconds) return '0s';
  const h = Math.floor(seconds / 3600);
  const m = Math.floor((seconds % 3600) / 60);
  const s = seconds % 60;
  return `${h}h ${m}m ${s}s`;
};

export default function SystemCards({ stats, netStats }) {
  const s = stats || {};
  const n = netStats || {};

  return (
    <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 xl:grid-cols-4 gap-6 mb-6">
      <div className="bg-gray-800 p-6 rounded-xl border border-gray-700 hover:border-gray-500 transition-colors">
        <h3 className="text-gray-400 text-sm font-medium mb-2 uppercase tracking-wider">CPU Usage</h3>
        <div className={`text-4xl font-bold ${getCpuColor(s.cpu_usage)}`}>
          {s.cpu_usage ?? 0}%
        </div>
      </div>

      <div className="bg-gray-800 p-6 rounded-xl border border-gray-700 hover:border-gray-500 transition-colors">
        <h3 className="text-gray-400 text-sm font-medium mb-2 uppercase tracking-wider">RAM Usage</h3>
        <div className={`text-4xl font-bold ${getRamColor(s.ram_usage)}`}>
          {s.ram_usage ?? 0}%
        </div>
      </div>

      <div className="bg-gray-800 p-6 rounded-xl border border-gray-700 hover:border-gray-500 transition-colors">
        <h3 className="text-gray-400 text-sm font-medium mb-2 uppercase tracking-wider">Disk Usage</h3>
        <div className="text-4xl font-bold text-green-500">
          {s.disk_usage ?? 0}%
        </div>
      </div>

      <div className="bg-gray-800 p-6 rounded-xl border border-gray-700 hover:border-gray-500 transition-colors">
        <h3 className="text-gray-400 text-sm font-medium mb-2 uppercase tracking-wider">Processes</h3>
        <div className="text-4xl font-bold text-green-500">
          {s.process_count ?? 0}
        </div>
      </div>
      
      <div className="bg-gray-800/80 p-6 rounded-xl border border-blue-900/50 hover:border-blue-500 transition-colors">
        <h3 className="text-gray-400 text-sm font-medium mb-2 uppercase tracking-wider">Total Connections</h3>
        <div className="text-4xl font-bold text-blue-400">
          {n.total_connections ?? 0}
        </div>
      </div>
      
      <div className="bg-gray-800/80 p-6 rounded-xl border border-blue-900/50 hover:border-blue-500 transition-colors">
        <h3 className="text-gray-400 text-sm font-medium mb-2 uppercase tracking-wider">Established</h3>
        <div className="text-4xl font-bold text-blue-400">
          {n.established ?? 0}
        </div>
      </div>
      
      <div className="bg-gray-800/80 p-6 rounded-xl border border-blue-900/50 hover:border-blue-500 transition-colors">
        <h3 className="text-gray-400 text-sm font-medium mb-2 uppercase tracking-wider">Listening</h3>
        <div className="text-4xl font-bold text-blue-400">
          {n.listening ?? 0}
        </div>
      </div>

      <div className="bg-gray-800 p-6 rounded-xl border border-gray-700 hover:border-gray-500 transition-colors">
        <h3 className="text-gray-400 text-sm font-medium mb-2 uppercase tracking-wider">Uptime</h3>
        <div className="text-2xl font-bold text-green-500 mt-2">
          {formatUptime(s.uptime)}
        </div>
        <div className="text-xs text-gray-500 mt-1">Host: {s.hostname || 'N/A'} ({s.system || 'N/A'})</div>
      </div>
    </div>
  );
}
