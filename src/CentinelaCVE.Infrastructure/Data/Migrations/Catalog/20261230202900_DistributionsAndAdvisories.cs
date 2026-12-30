using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace CentinelaCVE.Infrastructure.Data.Migrations.Catalog
{
    /// <inheritdoc />
    public partial class DistributionsAndAdvisories : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateTable(
                name: "Advisory",
                columns: table => new
                {
                    Id = table.Column<long>(type: "INTEGER", nullable: false)
                        .Annotation("Sqlite:Autoincrement", true),
                    Name = table.Column<string>(type: "TEXT", nullable: false),
                    Database = table.Column<string>(type: "TEXT", nullable: false),
                    Title = table.Column<string>(type: "TEXT", nullable: true),
                    PublishedAt = table.Column<DateTime>(type: "TEXT", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_Advisory", x => x.Id);
                });

            migrationBuilder.CreateTable(
                name: "AdvisoryCve",
                columns: table => new
                {
                    AdvisoryId = table.Column<long>(type: "INTEGER", nullable: false),
                    CveKey = table.Column<long>(type: "INTEGER", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_AdvisoryCve", x => new { x.AdvisoryId, x.CveKey });
                });

            migrationBuilder.CreateTable(
                name: "AdvisoryRange",
                columns: table => new
                {
                    Id = table.Column<long>(type: "INTEGER", nullable: false)
                        .Annotation("Sqlite:Autoincrement", true),
                    AdvisoryId = table.Column<long>(type: "INTEGER", nullable: false),
                    Ecosystem = table.Column<string>(type: "TEXT", nullable: false),
                    Package = table.Column<string>(type: "TEXT", nullable: false),
                    Introduced = table.Column<string>(type: "TEXT", nullable: true),
                    Fixed = table.Column<string>(type: "TEXT", nullable: true),
                    LastAffected = table.Column<string>(type: "TEXT", nullable: true),
                    Pocket = table.Column<string>(type: "TEXT", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_AdvisoryRange", x => x.Id);
                });

            migrationBuilder.CreateTable(
                name: "DistroPackage",
                columns: table => new
                {
                    Distro = table.Column<string>(type: "TEXT", nullable: false),
                    Release = table.Column<string>(type: "TEXT", nullable: false),
                    Binary = table.Column<string>(type: "TEXT", nullable: false),
                    Source = table.Column<string>(type: "TEXT", nullable: false),
                    Origin = table.Column<int>(type: "INTEGER", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_DistroPackage", x => new { x.Distro, x.Release, x.Binary, x.Source });
                });

            migrationBuilder.CreateTable(
                name: "DistroStatus",
                columns: table => new
                {
                    Id = table.Column<long>(type: "INTEGER", nullable: false)
                        .Annotation("Sqlite:Autoincrement", true),
                    CveKey = table.Column<long>(type: "INTEGER", nullable: false),
                    Distro = table.Column<string>(type: "TEXT", nullable: false),
                    Release = table.Column<string>(type: "TEXT", nullable: false),
                    Package = table.Column<string>(type: "TEXT", nullable: false),
                    Status = table.Column<int>(type: "INTEGER", nullable: false),
                    FixedVersion = table.Column<string>(type: "TEXT", nullable: true),
                    Pocket = table.Column<string>(type: "TEXT", nullable: true),
                    FetchedOnline = table.Column<DateTime>(type: "TEXT", nullable: true)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_DistroStatus", x => x.Id);
                });

            migrationBuilder.CreateIndex(
                name: "IX_Advisory_Database_Name",
                table: "Advisory",
                columns: new[] { "Database", "Name" },
                unique: true);

            migrationBuilder.CreateIndex(
                name: "IX_AdvisoryCve_CveKey",
                table: "AdvisoryCve",
                column: "CveKey");

            migrationBuilder.CreateIndex(
                name: "IX_AdvisoryRange_AdvisoryId",
                table: "AdvisoryRange",
                column: "AdvisoryId");

            migrationBuilder.CreateIndex(
                name: "IX_AdvisoryRange_Ecosystem_Package",
                table: "AdvisoryRange",
                columns: new[] { "Ecosystem", "Package" });

            migrationBuilder.CreateIndex(
                name: "IX_DistroStatus_CveKey",
                table: "DistroStatus",
                column: "CveKey");

            migrationBuilder.CreateIndex(
                name: "IX_DistroStatus_Distro_Release_Package",
                table: "DistroStatus",
                columns: new[] { "Distro", "Release", "Package" });
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "Advisory");

            migrationBuilder.DropTable(
                name: "AdvisoryCve");

            migrationBuilder.DropTable(
                name: "AdvisoryRange");

            migrationBuilder.DropTable(
                name: "DistroPackage");

            migrationBuilder.DropTable(
                name: "DistroStatus");
        }
    }
}
