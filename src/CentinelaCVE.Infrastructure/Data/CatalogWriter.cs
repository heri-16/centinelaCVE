using CentinelaCVE.Core;
using Microsoft.Data.Sqlite;

namespace CentinelaCVE.Infrastructure.Data;

/// <summary>Bulk writes with prepared statements: the baseline holds hundreds of thousands of records.</summary>
public sealed class CatalogWriter : IAsyncDisposable
{
    private readonly SqliteConnection _connection;
    private readonly Statement _cve, _cvss, _range, _reference, _fts, _deleteFts;
    private readonly Statement[] _deletes;

    public CatalogWriter(SqliteConnection connection)
    {
        _connection = connection;
        _cve = new(connection, "INSERT OR REPLACE INTO Cve (Key,Title,Description,IsRejected,PublishedAt,UpdatedAt,BaseScore,Severity,HasExploitReference) VALUES ($0,$1,$2,$3,$4,$5,$6,$7,$8)", 9);
        _cvss = new(connection, "INSERT INTO CvssScore (CveKey,Source,Version,Vector,Score,Severity) VALUES ($0,$1,$2,$3,$4,$5)", 6);
        _range = new(connection, "INSERT INTO AffectedRange (CveKey,Vendor,Product,Package,VersionType,Introduced,Fixed,LastAffected,Status,DefaultStatus) VALUES ($0,$1,$2,$3,$4,$5,$6,$7,$8,$9)", 10);
        _reference = new(connection, "INSERT INTO Reference (CveKey,Url,Source,IsExploit) VALUES ($0,$1,$2,$3)", 4);
        _fts = new(connection, "INSERT INTO CveFts (rowid,CveId,Title,Description,Products) VALUES ($0,$1,$2,$3,$4)", 5);
        _deleteFts = new(connection, "DELETE FROM CveFts WHERE rowid=$0", 1);
        _deletes = [.. new[] { "CvssScore", "AffectedRange", "Reference" }.Select(t => new Statement(connection, $"DELETE FROM {t} WHERE CveKey=$0", 1))];
    }

    /// <summary>Replaces each record as a whole, in one transaction.</summary>
    public void Upsert(IEnumerable<CveRecord> records)
    {
        using var tx = _connection.BeginTransaction();
        foreach (var r in records)
        {
            var key = r.Id.Key;
            foreach (var d in _deletes) d.Run(tx, key);
            _deleteFts.Run(tx, key);

            var best = r.BestScore;
            _cve.Run(tx, key, r.Title, r.Description, r.IsRejected, r.PublishedAt, r.UpdatedAt, best?.Score,
                (int)(best?.Severity ?? Severity.Unknown), r.References.Any(x => x.IsExploit));
            foreach (var s in r.Scores) _cvss.Run(tx, key, s.Source, s.Version, s.Vector, s.Score, (int)s.Severity);
            foreach (var a in r.Ranges)
                _range.Run(tx, key, a.Vendor, a.Product, a.Package, a.VersionType, a.Introduced, a.Fixed, a.LastAffected, (int)a.Status, (int)a.DefaultStatus);
            foreach (var x in r.References) _reference.Run(tx, key, x.Url, x.Source, x.IsExploit);

            var products = string.Join(' ', r.Ranges.SelectMany(a => new[] { a.Vendor, a.Product, a.Package })
                .Where(p => p is not null).Distinct(StringComparer.OrdinalIgnoreCase));
            _fts.Run(tx, key, r.Id.ToString(), r.Title ?? "", r.Description, products);
        }

        tx.Commit();
    }

    /// <summary>Swaps a whole table for a new snapshot, so entries the publisher withdrew also disappear.</summary>
    public static int ReplaceAll(SqliteConnection connection, string table, string[] columns, IEnumerable<object?[]> rows)
    {
        using var tx = connection.BeginTransaction();
        var count = Replace(connection, tx, table, columns, rows, null);
        tx.Commit();
        return count;
    }

    /// <param name="scope">Condition limiting which rows are replaced. Constant SQL only; values go in <paramref name="scopeValues"/>.</param>
    public static int Replace(SqliteConnection connection, SqliteTransaction tx, string table, string[] columns,
        IEnumerable<object?[]> rows, string? scope, params (string Name, object Value)[] scopeValues)
    {
        using (var delete = connection.CreateCommand())
        {
            delete.Transaction = tx;
            delete.CommandText = $"DELETE FROM {table}" + (scope is null ? "" : " WHERE " + scope);
            foreach (var (name, value) in scopeValues) delete.Parameters.AddWithValue(name, value);
            delete.ExecuteNonQuery();
        }

        using var insert = new Statement(connection,
            $"INSERT OR REPLACE INTO {table} ({string.Join(',', columns)}) VALUES ({string.Join(',', columns.Select((_, i) => "$" + i))})", columns.Length);
        var count = 0;
        foreach (var row in rows)
        {
            insert.Run(tx, row);
            count++;
        }

        if (count == 0) throw new InvalidDataException($"Empty snapshot for {table}");
        return count;
    }

    public ValueTask DisposeAsync()
    {
        foreach (var s in (Statement[])[_cve, _cvss, _range, _reference, _fts, _deleteFts, .. _deletes]) s.Dispose();
        return ValueTask.CompletedTask;
    }

    internal sealed class Statement : IDisposable
    {
        private readonly SqliteCommand _command;

        public Statement(SqliteConnection connection, string sql, int parameters)
        {
            _command = connection.CreateCommand();
            _command.CommandText = sql;
            for (var i = 0; i < parameters; i++) _command.Parameters.Add(new SqliteParameter { ParameterName = "$" + i });
        }

        public void Run(SqliteTransaction tx, params object?[] values)
        {
            _command.Transaction = tx;
            for (var i = 0; i < values.Length; i++) _command.Parameters[i].Value = values[i] ?? DBNull.Value;
            _command.ExecuteNonQuery();
        }

        public void Dispose() => _command.Dispose();
    }
}
