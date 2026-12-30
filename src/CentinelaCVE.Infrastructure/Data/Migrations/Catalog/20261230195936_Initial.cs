using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace CentinelaCVE.Infrastructure.Data.Migrations.Catalog
{
    /// <inheritdoc />
    public partial class Initial : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateTable(
                name: "AffectedRange",
                columns: table => new
                {
                    Id = table.Column<long>(type: "INTEGER", nullable: false)
                        .Annotation("Sqlite:Autoincrement", true),
                    CveKey = table.Column<long>(type: "INTEGER", nullable: false),
                    Vendor = table.Column<string>(type: "TEXT", nullable: true),
                    Product = table.Column<string>(type: "TEXT", nullable: true),
                    Package = table.Column<string>(type: "TEXT", nullable: true),
                    VersionType = table.Column<string>(type: "TEXT", nullable: true),
                    Introduced = table.Column<string>(type: "TEXT", nullable: true),
                    Fixed = table.Column<string>(type: "TEXT", nullable: true),
                    LastAffected = table.Column<string>(type: "TEXT", nullable: true),
                    Status = table.Column<int>(type: "INTEGER", nullable: false),
                    DefaultStatus = table.Column<int>(type: "INTEGER", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_AffectedRange", x => x.Id);
                });

            migrationBuilder.CreateTable(
                name: "Cve",
                columns: table => new
                {
                    Key = table.Column<long>(type: "INTEGER", nullable: false),
                    Title = table.Column<string>(type: "TEXT", nullable: true),
                    Description = table.Column<string>(type: "TEXT", nullable: false),
                    IsRejected = table.Column<bool>(type: "INTEGER", nullable: false),
                    PublishedAt = table.Column<DateTime>(type: "TEXT", nullable: true),
                    UpdatedAt = table.Column<DateTime>(type: "TEXT", nullable: true),
                    BaseScore = table.Column<double>(type: "REAL", nullable: true),
                    Severity = table.Column<int>(type: "INTEGER", nullable: false),
                    HasExploitReference = table.Column<bool>(type: "INTEGER", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_Cve", x => x.Key);
                });

            migrationBuilder.CreateTable(
                name: "CvssScore",
                columns: table => new
                {
                    Id = table.Column<long>(type: "INTEGER", nullable: false)
                        .Annotation("Sqlite:Autoincrement", true),
                    CveKey = table.Column<long>(type: "INTEGER", nullable: false),
                    Source = table.Column<string>(type: "TEXT", nullable: false),
                    Version = table.Column<string>(type: "TEXT", nullable: false),
                    Vector = table.Column<string>(type: "TEXT", nullable: true),
                    Score = table.Column<double>(type: "REAL", nullable: false),
                    Severity = table.Column<int>(type: "INTEGER", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_CvssScore", x => x.Id);
                });

            migrationBuilder.CreateTable(
                name: "EpssScore",
                columns: table => new
                {
                    CveKey = table.Column<long>(type: "INTEGER", nullable: false),
                    Score = table.Column<double>(type: "REAL", nullable: false),
                    Percentile = table.Column<double>(type: "REAL", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_EpssScore", x => x.CveKey);
                });

            migrationBuilder.CreateTable(
                name: "ExploitRef",
                columns: table => new
                {
                    ExploitDbId = table.Column<long>(type: "INTEGER", nullable: false),
                    CveKey = table.Column<long>(type: "INTEGER", nullable: false),
                    Title = table.Column<string>(type: "TEXT", nullable: false),
                    PublishedAt = table.Column<DateOnly>(type: "TEXT", nullable: true),
                    Verified = table.Column<bool>(type: "INTEGER", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_ExploitRef", x => new { x.CveKey, x.ExploitDbId });
                });

            migrationBuilder.CreateTable(
                name: "KevEntry",
                columns: table => new
                {
                    CveKey = table.Column<long>(type: "INTEGER", nullable: false),
                    Name = table.Column<string>(type: "TEXT", nullable: false),
                    DateAdded = table.Column<DateOnly>(type: "TEXT", nullable: false),
                    DueDate = table.Column<DateOnly>(type: "TEXT", nullable: true),
                    RequiredAction = table.Column<string>(type: "TEXT", nullable: false),
                    KnownRansomware = table.Column<bool>(type: "INTEGER", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_KevEntry", x => x.CveKey);
                });

            migrationBuilder.CreateTable(
                name: "Reference",
                columns: table => new
                {
                    Id = table.Column<long>(type: "INTEGER", nullable: false)
                        .Annotation("Sqlite:Autoincrement", true),
                    CveKey = table.Column<long>(type: "INTEGER", nullable: false),
                    Url = table.Column<string>(type: "TEXT", nullable: false),
                    Source = table.Column<string>(type: "TEXT", nullable: false),
                    IsExploit = table.Column<bool>(type: "INTEGER", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_Reference", x => x.Id);
                });

            migrationBuilder.CreateTable(
                name: "SourceState",
                columns: table => new
                {
                    Source = table.Column<string>(type: "TEXT", nullable: false),
                    Cursor = table.Column<string>(type: "TEXT", nullable: true),
                    ETag = table.Column<string>(type: "TEXT", nullable: true),
                    DataDate = table.Column<DateTime>(type: "TEXT", nullable: true),
                    LastAttemptAt = table.Column<DateTime>(type: "TEXT", nullable: true),
                    LastSuccessAt = table.Column<DateTime>(type: "TEXT", nullable: true),
                    LastError = table.Column<int>(type: "INTEGER", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_SourceState", x => x.Source);
                });

            migrationBuilder.CreateIndex(
                name: "IX_AffectedRange_CveKey",
                table: "AffectedRange",
                column: "CveKey");

            migrationBuilder.CreateIndex(
                name: "IX_Cve_IsRejected_Severity_BaseScore_HasExploitReference",
                table: "Cve",
                columns: new[] { "IsRejected", "Severity", "BaseScore", "HasExploitReference" });

            migrationBuilder.CreateIndex(
                name: "IX_CvssScore_CveKey",
                table: "CvssScore",
                column: "CveKey");

            migrationBuilder.CreateIndex(
                name: "IX_Reference_CveKey",
                table: "Reference",
                column: "CveKey");

            // Contentless: the text lives in Cve, the index only stores terms.
            migrationBuilder.Sql("""
                CREATE VIRTUAL TABLE CveFts USING fts5(
                    CveId, Title, Description, Products,
                    content='', contentless_delete=1, tokenize='unicode61 remove_diacritics 2', prefix='2 3')
                """);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.Sql("DROP TABLE CveFts");

            migrationBuilder.DropTable(
                name: "AffectedRange");

            migrationBuilder.DropTable(
                name: "Cve");

            migrationBuilder.DropTable(
                name: "CvssScore");

            migrationBuilder.DropTable(
                name: "EpssScore");

            migrationBuilder.DropTable(
                name: "ExploitRef");

            migrationBuilder.DropTable(
                name: "KevEntry");

            migrationBuilder.DropTable(
                name: "Reference");

            migrationBuilder.DropTable(
                name: "SourceState");
        }
    }
}
