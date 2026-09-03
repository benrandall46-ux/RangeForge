/* =====================================================================
   RangeForge — MS SQL schema
   Run against your SQL Server (WIN-T4F743BBBRF). Creates DB [RangeForge].
   Idempotent-ish: guards each object with existence checks.
   ===================================================================== */

IF DB_ID('RangeForge') IS NULL
    CREATE DATABASE [RangeForge];
GO
USE [RangeForge];
GO

/* ---------- Scope profiles (editable in UI) ---------- */
IF OBJECT_ID('dbo.ScopeProfiles') IS NULL
CREATE TABLE dbo.ScopeProfiles (
    Id            INT IDENTITY(1,1) PRIMARY KEY,
    Name          NVARCHAR(100) NOT NULL UNIQUE,
    IsActive      BIT NOT NULL DEFAULT 0,
    CreatedUtc    DATETIME2 NOT NULL DEFAULT SYSUTCDATETIME()
);
GO

IF OBJECT_ID('dbo.ScopeEntries') IS NULL
CREATE TABLE dbo.ScopeEntries (
    Id            INT IDENTITY(1,1) PRIMARY KEY,
    ProfileId     INT NOT NULL REFERENCES dbo.ScopeProfiles(Id) ON DELETE CASCADE,
    -- 'cidr' (e.g. 10.10.0.0/16) or 'domain' (e.g. *.thm, dvwa.local)
    EntryType     NVARCHAR(10) NOT NULL,
    Value         NVARCHAR(255) NOT NULL,
    Note          NVARCHAR(255) NULL
);
GO

/* ---------- Execution targets (Local / Kali SSH) ---------- */
IF OBJECT_ID('dbo.Executors') IS NULL
CREATE TABLE dbo.Executors (
    Id            INT IDENTITY(1,1) PRIMARY KEY,
    Name          NVARCHAR(100) NOT NULL UNIQUE,   -- 'Local', 'Kali'
    Kind          NVARCHAR(20)  NOT NULL,          -- 'local' | 'ssh'
    Host          NVARCHAR(255) NULL,
    Port          INT NULL DEFAULT 22,
    Username      NVARCHAR(100) NULL,
    AuthMethod    NVARCHAR(20)  NULL,              -- 'key' | 'password'
    -- Secrets are NOT stored here in cleartext; the app keeps them DPAPI-encrypted
    -- in appsettings.local.json and references this row by Name.
    IsDefault     BIT NOT NULL DEFAULT 0
);
GO

/* ---------- Registered tools/plugins ---------- */
IF OBJECT_ID('dbo.Plugins') IS NULL
CREATE TABLE dbo.Plugins (
    Id            INT IDENTITY(1,1) PRIMARY KEY,
    ToolId        NVARCHAR(100) NOT NULL UNIQUE,   -- matches manifest "id"
    Name          NVARCHAR(150) NOT NULL,
    Category      NVARCHAR(50)  NOT NULL,
    Runner        NVARCHAR(20)  NOT NULL,          -- builtin|python|binary|cpp-dll
    Version       NVARCHAR(30)  NULL,
    Enabled       BIT NOT NULL DEFAULT 1,
    ManifestPath  NVARCHAR(400) NULL
);
GO

/* ---------- Jobs (one tool execution) ---------- */
IF OBJECT_ID('dbo.Jobs') IS NULL
CREATE TABLE dbo.Jobs (
    Id            BIGINT IDENTITY(1,1) PRIMARY KEY,
    ToolId        NVARCHAR(100) NOT NULL,
    ExecutorName  NVARCHAR(100) NOT NULL,
    ScopeProfile  NVARCHAR(100) NULL,
    Target        NVARCHAR(255) NULL,
    ParamsJson    NVARCHAR(MAX) NULL,              -- form values as JSON
    CommandLine   NVARCHAR(MAX) NULL,              -- exact command run (repro)
    Status        NVARCHAR(20)  NOT NULL DEFAULT 'queued', -- queued|running|done|failed|blocked|canceled
    ExitCode      INT NULL,
    StartedUtc    DATETIME2 NULL,
    FinishedUtc   DATETIME2 NULL,
    StdOut        NVARCHAR(MAX) NULL,
    StdErr        NVARCHAR(MAX) NULL,
    Error         NVARCHAR(MAX) NULL
);
GO
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name='IX_Jobs_Status')
    CREATE INDEX IX_Jobs_Status ON dbo.Jobs(Status, StartedUtc DESC);
GO

/* ---------- Findings (unified across engines) ---------- */
IF OBJECT_ID('dbo.Findings') IS NULL
CREATE TABLE dbo.Findings (
    Id            BIGINT IDENTITY(1,1) PRIMARY KEY,
    JobId         BIGINT NOT NULL REFERENCES dbo.Jobs(Id) ON DELETE CASCADE,
    Title         NVARCHAR(255) NOT NULL,
    Severity      NVARCHAR(20)  NOT NULL,          -- Info|Low|Medium|High|Critical
    Category      NVARCHAR(100) NULL,              -- e.g. 'A03:2021 Injection'
    Target        NVARCHAR(255) NULL,
    Source        NVARCHAR(50)  NULL,              -- 'custom'|'zap'|'nuclei'|'nmap'
    Cvss          DECIMAL(3,1)  NULL,
    Request       NVARCHAR(MAX) NULL,
    Response      NVARCHAR(MAX) NULL,
    ReproSteps    NVARCHAR(MAX) NULL,
    Description   NVARCHAR(MAX) NULL,
    CreatedUtc    DATETIME2 NOT NULL DEFAULT SYSUTCDATETIME()
);
GO
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name='IX_Findings_Job')
    CREATE INDEX IX_Findings_Job ON dbo.Findings(JobId);
GO

/* ---------- Evidence (files/screens attached to a finding or job) ---------- */
IF OBJECT_ID('dbo.Evidence') IS NULL
CREATE TABLE dbo.Evidence (
    Id            BIGINT IDENTITY(1,1) PRIMARY KEY,
    JobId         BIGINT NULL REFERENCES dbo.Jobs(Id) ON DELETE CASCADE,
    FindingId     BIGINT NULL,
    Kind          NVARCHAR(20) NOT NULL,           -- 'text'|'file'|'image'
    Label         NVARCHAR(255) NULL,
    Path          NVARCHAR(600) NULL,              -- artifact on disk
    Content       NVARCHAR(MAX) NULL,
    CreatedUtc    DATETIME2 NOT NULL DEFAULT SYSUTCDATETIME()
);
GO

/* ---------- Reports ---------- */
IF OBJECT_ID('dbo.Reports') IS NULL
CREATE TABLE dbo.Reports (
    Id            BIGINT IDENTITY(1,1) PRIMARY KEY,
    Title         NVARCHAR(255) NOT NULL,
    ScopeProfile  NVARCHAR(100) NULL,
    JobIdsJson    NVARCHAR(MAX) NULL,              -- jobs included
    Format        NVARCHAR(10)  NOT NULL DEFAULT 'html',
    Path          NVARCHAR(600) NULL,
    CreatedUtc    DATETIME2 NOT NULL DEFAULT SYSUTCDATETIME()
);
GO

/* ---------- Target / engagement workspaces ---------- */
IF OBJECT_ID('dbo.Targets') IS NULL
CREATE TABLE dbo.Targets (
    Id          INT IDENTITY(1,1) PRIMARY KEY,
    Name        NVARCHAR(150) NULL,
    Address     NVARCHAR(255) NOT NULL,
    Os          NVARCHAR(100) NULL,
    Tags        NVARCHAR(300) NULL,
    Notes       NVARCHAR(MAX) NULL,
    IsActive    BIT NOT NULL DEFAULT 0,
    CreatedUtc  DATETIME2 NOT NULL DEFAULT SYSUTCDATETIME()
);
GO
IF OBJECT_ID('dbo.Loot') IS NULL
CREATE TABLE dbo.Loot (
    Id          INT IDENTITY(1,1) PRIMARY KEY,
    TargetId    INT NOT NULL REFERENCES dbo.Targets(Id) ON DELETE CASCADE,
    Type        NVARCHAR(50) NULL,          -- cred | hash | token | note
    Value       NVARCHAR(1000) NULL,
    Note        NVARCHAR(500) NULL,
    CreatedUtc  DATETIME2 NOT NULL DEFAULT SYSUTCDATETIME()
);
GO

/* ---------- Per-target evidence (screenshots) ---------- */
IF OBJECT_ID('dbo.TargetEvidence') IS NULL
CREATE TABLE dbo.TargetEvidence (
    Id          INT IDENTITY(1,1) PRIMARY KEY,
    TargetId    INT NOT NULL,
    Caption     NVARCHAR(300) NULL,
    Path        NVARCHAR(600) NULL,
    CreatedUtc  DATETIME2 NOT NULL DEFAULT SYSUTCDATETIME()
);
GO

/* ---------- Doc metadata: user-assigned group + tags for indexed docs ---------- */
IF OBJECT_ID('dbo.DocMeta') IS NULL
CREATE TABLE dbo.DocMeta (
    Path          NVARCHAR(600) NOT NULL PRIMARY KEY,
    GroupName     NVARCHAR(100) NULL,
    Tags          NVARCHAR(MAX) NULL,          -- comma-separated
    UpdatedUtc    DATETIME2 NOT NULL DEFAULT SYSUTCDATETIME()
);
GO

/* ---------- Wordlists stored in the database ---------- */
IF OBJECT_ID('dbo.Wordlists') IS NULL
CREATE TABLE dbo.Wordlists (
    Id            INT IDENTITY(1,1) PRIMARY KEY,
    Name          NVARCHAR(200) NOT NULL UNIQUE,
    Source        NVARCHAR(600) NULL,
    LineCount     INT NULL,
    SizeBytes     BIGINT NULL,
    Content       NVARCHAR(MAX) NULL,
    CreatedUtc    DATETIME2 NOT NULL DEFAULT SYSUTCDATETIME()
);
GO

/* ---------- RMM asset inventory ---------- */
IF OBJECT_ID('dbo.Assets') IS NULL
CREATE TABLE dbo.Assets (
    HostName      NVARCHAR(100) NOT NULL PRIMARY KEY,   -- the configured host label
    Kind          NVARCHAR(10)  NULL,                   -- ssh | winrm
    Address       NVARCHAR(255) NULL,
    Os            NVARCHAR(255) NULL,
    IpAddresses   NVARCHAR(400) NULL,
    Uptime        NVARCHAR(100) NULL,
    MemMB         INT NULL,
    DiskUsedPct   INT NULL,
    DiskInfo      NVARCHAR(400) NULL,
    Reachable     BIT NULL,
    LastSeenUtc   DATETIME2 NULL,
    UpdatedUtc    DATETIME2 NOT NULL DEFAULT SYSUTCDATETIME()
);
GO

/* ---------- BeEF hooked browsers + results ---------- */
IF OBJECT_ID('dbo.BeefSessions') IS NULL
CREATE TABLE dbo.BeefSessions (
    Id          NVARCHAR(32) NOT NULL PRIMARY KEY,
    Ip          NVARCHAR(64) NULL,
    UserAgent   NVARCHAR(500) NULL,
    Platform    NVARCHAR(100) NULL,
    Url         NVARCHAR(2000) NULL,
    DetailsJson NVARCHAR(MAX) NULL,
    FirstSeen   DATETIME2 NULL,
    LastSeen    DATETIME2 NULL
);
GO
IF OBJECT_ID('dbo.BeefResults') IS NULL
CREATE TABLE dbo.BeefResults (
    Id          BIGINT IDENTITY(1,1) PRIMARY KEY,
    SessionId   NVARCHAR(32) NULL,
    Module      NVARCHAR(100) NULL,
    Result      NVARCHAR(MAX) NULL,
    CreatedUtc  DATETIME2 NOT NULL DEFAULT SYSUTCDATETIME()
);
GO

/* ---------- Proxy history ---------- */
IF OBJECT_ID('dbo.ProxyHistory') IS NULL
CREATE TABLE dbo.ProxyHistory (
    Id       BIGINT IDENTITY(1,1) PRIMARY KEY,
    Time     DATETIME2 NOT NULL DEFAULT SYSUTCDATETIME(),
    Method   NVARCHAR(10) NULL,
    Url      NVARCHAR(2000) NULL,
    Host     NVARCHAR(255) NULL,
    Https    BIT NULL,
    Status   INT NULL,
    Length   BIGINT NULL,
    Ms       BIGINT NULL
);
GO

/* ---------- Scheduled tool runs ---------- */
IF OBJECT_ID('dbo.Schedules') IS NULL
CREATE TABLE dbo.Schedules (
    Id              INT IDENTITY(1,1) PRIMARY KEY,
    Name            NVARCHAR(150) NOT NULL,
    ToolId          NVARCHAR(100) NOT NULL,
    ExecutorName    NVARCHAR(100) NOT NULL,
    ParamsJson      NVARCHAR(MAX) NULL,
    IntervalMinutes INT NOT NULL DEFAULT 60,
    Enabled         BIT NOT NULL DEFAULT 1,
    NextRunUtc      DATETIME2 NULL,
    LastRunUtc      DATETIME2 NULL,
    CreatedUtc      DATETIME2 NOT NULL DEFAULT SYSUTCDATETIME()
);
GO

/* ---------- Seed: a Local + Kali executor and a couple scope profiles ---------- */
IF NOT EXISTS (SELECT 1 FROM dbo.Executors WHERE Name='Local')
    INSERT dbo.Executors(Name,Kind,IsDefault) VALUES ('Local','local',1);
IF NOT EXISTS (SELECT 1 FROM dbo.Executors WHERE Name='Kali')
    INSERT dbo.Executors(Name,Kind,Host,Port,AuthMethod) VALUES ('Kali','ssh',NULL,22,'key');

IF NOT EXISTS (SELECT 1 FROM dbo.ScopeProfiles WHERE Name='Internal Lab')
    INSERT dbo.ScopeProfiles(Name,IsActive) VALUES ('Internal Lab',1);
IF NOT EXISTS (SELECT 1 FROM dbo.ScopeProfiles WHERE Name='TryHackMe')
    INSERT dbo.ScopeProfiles(Name,IsActive) VALUES ('TryHackMe',0);
GO

-- Seed common lab ranges into Internal Lab (RFC1918 + THM 10.10.0.0/16)
DECLARE @lab INT = (SELECT Id FROM dbo.ScopeProfiles WHERE Name='Internal Lab');
IF @lab IS NOT NULL AND NOT EXISTS (SELECT 1 FROM dbo.ScopeEntries WHERE ProfileId=@lab)
BEGIN
    INSERT dbo.ScopeEntries(ProfileId,EntryType,Value,Note) VALUES
      (@lab,'cidr','192.168.0.0/16','Home lab'),
      (@lab,'cidr','10.0.0.0/8','Lab / VPN'),
      (@lab,'domain','dvwa.local','DVWA test box');
END
DECLARE @thm INT = (SELECT Id FROM dbo.ScopeProfiles WHERE Name='TryHackMe');
IF @thm IS NOT NULL AND NOT EXISTS (SELECT 1 FROM dbo.ScopeEntries WHERE ProfileId=@thm)
    INSERT dbo.ScopeEntries(ProfileId,EntryType,Value,Note) VALUES
      (@thm,'cidr','10.10.0.0/16','THM VPN range');
GO

PRINT 'RangeForge schema ready.';
GO
