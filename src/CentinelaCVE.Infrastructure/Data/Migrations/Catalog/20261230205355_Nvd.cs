using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace CentinelaCVE.Infrastructure.Data.Migrations.Catalog
{
    /// <inheritdoc />
    public partial class Nvd : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateTable(
                name: "NvdRecord",
                columns: table => new
                {
                    CveKey = table.Column<long>(type: "INTEGER", nullable: false),
                    Status = table.Column<string>(type: "TEXT", nullable: false),
                    Score = table.Column<double>(type: "REAL", nullable: true),
                    Vector = table.Column<string>(type: "TEXT", nullable: true),
                    CvssVersion = table.Column<string>(type: "TEXT", nullable: true),
                    CvssSource = table.Column<string>(type: "TEXT", nullable: true),
                    Weaknesses = table.Column<string>(type: "TEXT", nullable: false),
                    Cpes = table.Column<string>(type: "TEXT", nullable: false),
                    UpdatedAt = table.Column<DateTime>(type: "TEXT", nullable: true),
                    FetchedAt = table.Column<DateTime>(type: "TEXT", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_NvdRecord", x => x.CveKey);
                });
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "NvdRecord");
        }
    }
}
