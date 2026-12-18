// Data table in the Mantine style: bordered rows, hover highlight, empty state.
export function Table({ columns, rows, rowKey, empty = 'No data yet', loading = false }) {
  return (
    <div className="overflow-x-auto rounded-lg border border-dark-4">
      <table className="w-full border-collapse text-sm">
        <thead className="bg-dark-8/50">
          <tr>
            {columns.map((c) => (
              <th key={c.key} className={`px-3 py-2.5 text-left font-semibold text-dark-1 whitespace-nowrap ${c.className || ''}`}>
                {c.header}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.map((row) => (
            <tr key={rowKey(row)} className="border-t border-dark-4 transition-colors hover:bg-dark-5/40">
              {columns.map((c) => (
                <td key={c.key} className={`px-3 py-2.5 align-middle ${c.className || ''}`}>
                  {c.render ? c.render(row) : row[c.key]}
                </td>
              ))}
            </tr>
          ))}
          {!rows.length && (
            <tr className="border-t border-dark-4">
              <td colSpan={columns.length} className="px-3 py-8 text-center text-dark-2">
                {loading ? 'Loading…' : empty}
              </td>
            </tr>
          )}
        </tbody>
      </table>
    </div>
  );
}
