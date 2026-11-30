#include "gtest/gtest.h"
#include "../mock_table.h"
#include "teammgr.h"
#include <dlfcn.h>
#include <sys/stat.h>

extern int (*callback)(const std::string &cmd, std::string &stdout);
extern std::vector<std::string> mockCallArgs;
static std::vector< std::pair<pid_t, int> > mockKillCommands;
static std::map<std::string, std::FILE*> pidFiles;
static std::map<std::string, bool> mockEnslavedPorts;

static int (*callback_kill)(pid_t pid, int sig) = NULL;
static std::pair<bool, FILE*> (*callback_fopen)(const char *pathname, const char *mode) = NULL;
static int (*callback_lstat)(const char *path, struct stat *buf) = NULL;

static int cb_kill(pid_t pid, int sig)
{
    mockKillCommands.push_back(std::make_pair(pid, sig));
    if (!sig)
    {
        errno = ESRCH;
        return -1;
    }
    else
    {
        return 0;
    }
}

int kill(pid_t pid, int sig)
{
    if (callback_kill)
    {
        return callback_kill(pid, sig);
    }
    int (*realfunc)(pid_t, int) =
        (int(*)(pid_t, int))(dlsym (RTLD_NEXT, "kill"));
    return realfunc(pid, sig);
}

static std::pair<bool, FILE*> cb_fopen(const char *pathname, const char *mode)
{
    auto pidFileSearch = pidFiles.find(pathname);
    if (pidFileSearch != pidFiles.end())
    {
        if (!pidFileSearch->second)
        {
            errno = ENOENT;
        }
        return std::make_pair(true, pidFileSearch->second);
    }
    else
    {
        return std::make_pair(false, (FILE*)NULL);
    }
}

// On 32-bit architectures, if 64-bit file offsets/support for large files is
// enabled, then fopen is a macro that maps to fopen64. Don't redefine fopen
// in that case.
#if not(defined _FILE_OFFSET_BITS && _FILE_OFFSET_BITS == 64)
FILE* fopen(const char *pathname, const char *mode)
{
    if (callback_fopen)
    {
        std::pair<bool, FILE*> callback_fd = callback_fopen(pathname, mode);
        if (callback_fd.first)
        {
            return callback_fd.second;
        }
    }
    FILE* (*realfunc)(const char *, const char *) =
        (FILE*  (*)(const char *, const char *))(dlsym (RTLD_NEXT, "fopen"));
    return realfunc(pathname, mode);
}
#endif

FILE* fopen64(const char *pathname, const char *mode)
{
    if (callback_fopen)
    {
        std::pair<bool, FILE*> callback_fd = callback_fopen(pathname, mode);
        if (callback_fd.first)
        {
            return callback_fd.second;
        }
    }
    FILE* (*realfunc)(const char *, const char *) =
        (FILE*  (*)(const char *, const char *))(dlsym (RTLD_NEXT, "fopen64"));
    return realfunc(pathname, mode);
}

static int cb_lstat(const char *path, struct stat *buf)
{
    auto enslaved = mockEnslavedPorts.find(path);
    if (enslaved != mockEnslavedPorts.end() && enslaved->second)
    {
        memset(buf, 0, sizeof(struct stat));
        buf->st_mode = S_IFLNK;
        return 0;
    }
    errno = ENOENT;
    return -1;
}

int lstat(const char *path, struct stat *buf)
{
    if (callback_lstat)
    {
        return callback_lstat(path, buf);
    }
    int (*realfunc)(const char *, struct stat *) =
        (int (*)(const char *, struct stat *))(dlsym (RTLD_NEXT, "lstat"));
    return realfunc(path, buf);
}

int cb(const std::string &cmd, std::string &stdout)
{
    mockCallArgs.push_back(cmd);

    // Model the kernel enslaving the member when 'teamdctl ... port add'
    // succeeds, so later member limit checks see the current membership.
    size_t port_add_pos = cmd.rfind("port add ");
    if (port_add_pos != std::string::npos &&
            cmd.find("port add") == port_add_pos)
    {
        // The port name is shell-quoted in the command
        std::string port = cmd.substr(port_add_pos + std::string("port add ").size());
        if (port.size() >= 2 && port.front() == '"' && port.back() == '"')
        {
            port = port.substr(1, port.size() - 2);
        }
        mockEnslavedPorts["/sys/class/net/" + port + "/master"] = true;
    }
    if (cmd.find("/usr/bin/teamd -r -t PortChannel382") != std::string::npos)
    {
        mkdir("/var/run/teamd", 0755);
        std::FILE* pidFile = std::tmpfile();
        std::fputs("1234", pidFile);
        std::rewind(pidFile);
        pidFiles["/var/run/teamd/PortChannel382.pid"] = pidFile;
        return 1;
    }
    else if (cmd.find("/usr/bin/teamd -r -t PortChannel812") != std::string::npos)
    {
        pidFiles["/var/run/teamd/PortChannel812.pid"] = NULL;
        return 1;
    }
    else if (cmd.find("/usr/bin/teamd -r -t PortChannel495") != std::string::npos)
    {
        mkdir("/var/run/teamd", 0755);
        std::FILE* pidFile = std::tmpfile();
        std::fputs("5678", pidFile);
        std::rewind(pidFile);
        pidFiles["/var/run/teamd/PortChannel495.pid"] = pidFile;
        return 0;
    }
    else if (cmd.find("/usr/bin/teamd -r -t PortChannel198") != std::string::npos)
    {
        pidFiles["/var/run/teamd/PortChannel198.pid"] = NULL;
    }
    else
    {
        for (int i = 600; i < 620; i++)
        {
            if (cmd.find(std::string("/usr/bin/teamd -r -t PortChannel") + std::to_string(i)) != std::string::npos)
            {
                pidFiles[std::string("/var/run/teamd/PortChannel") + std::to_string(i) + std::string(".pid")] = NULL;
            }
        }
    }
    return 0;
}

namespace teammgr_ut
{
    struct TeamMgrTest : public ::testing::Test
    {
        std::shared_ptr<swss::DBConnector> m_config_db;
        std::shared_ptr<swss::DBConnector> m_app_db;
        std::shared_ptr<swss::DBConnector> m_state_db;
        std::vector<TableConnector> cfg_lag_tables;

        virtual void SetUp() override
        {
            testing_db::reset();
            m_config_db = std::make_shared<swss::DBConnector>("CONFIG_DB", 0);
            m_app_db = std::make_shared<swss::DBConnector>("APPL_DB", 0);
            m_state_db = std::make_shared<swss::DBConnector>("STATE_DB", 0);

            swss::Table metadata_table = swss::Table(m_config_db.get(), CFG_DEVICE_METADATA_TABLE_NAME);
            std::vector<swss::FieldValueTuple> vec;
            vec.emplace_back("mac", "01:23:45:67:89:ab");
            metadata_table.set("localhost", vec);

            TableConnector conf_lag_table(m_config_db.get(), CFG_LAG_TABLE_NAME);
            TableConnector conf_lag_member_table(m_config_db.get(), CFG_LAG_MEMBER_TABLE_NAME);
            TableConnector state_port_table(m_state_db.get(), STATE_PORT_TABLE_NAME);

            std::vector<TableConnector> tables = {
                conf_lag_table,
                conf_lag_member_table,
                state_port_table
            };

            cfg_lag_tables = tables;
            mockCallArgs.clear();
            mockKillCommands.clear();
            pidFiles.clear();
            mockEnslavedPorts.clear();
            callback = cb;
            callback_kill = cb_kill;
            callback_fopen = cb_fopen;
            callback_lstat = cb_lstat;
        }

        virtual void TearDown() override
        {
            callback = NULL;
            callback_kill = NULL;
            callback_fopen = NULL;
            callback_lstat = NULL;
        }
    };

    TEST_F(TeamMgrTest, testProcessKilledAfterAddLagFailure)
    {
        swss::TeamMgr teammgr(m_config_db.get(), m_app_db.get(), m_state_db.get(), cfg_lag_tables);
        swss::Table cfg_lag_table = swss::Table(m_config_db.get(), CFG_LAG_TABLE_NAME);
        cfg_lag_table.set("PortChannel382", { { "admin_status", "up" },
                                            { "mtu", "9100" },
                                            { "lacp_key", "auto" },
                                            { "min_links", "2" } });
        teammgr.addExistingData(&cfg_lag_table);
        teammgr.doTask();
        ASSERT_NE(mockCallArgs.size(), 0);
        EXPECT_NE(mockCallArgs.front().find("/usr/bin/teamd -r -t PortChannel382"), std::string::npos);
        EXPECT_EQ(mockCallArgs.size(), 1);
        EXPECT_EQ(mockKillCommands.size(), 1);
        EXPECT_EQ(mockKillCommands.front().first, 1234);
        EXPECT_EQ(mockKillCommands.front().second, SIGTERM);
    }

    TEST_F(TeamMgrTest, testProcessPidFileMissingAfterAddLagFailure)
    {
        swss::TeamMgr teammgr(m_config_db.get(), m_app_db.get(), m_state_db.get(), cfg_lag_tables);
        swss::Table cfg_lag_table = swss::Table(m_config_db.get(), CFG_LAG_TABLE_NAME);
        cfg_lag_table.set("PortChannel812", { { "admin_status", "up" },
                                            { "mtu", "9100" },
                                            { "fallback", "true" },
                                            { "lacp_key", "auto" },
                                            { "min_links", "1" } });
        teammgr.addExistingData(&cfg_lag_table);
        teammgr.doTask();
        ASSERT_NE(mockCallArgs.size(), 0);
        EXPECT_NE(mockCallArgs.front().find("/usr/bin/teamd -r -t PortChannel812"), std::string::npos);
        EXPECT_EQ(mockCallArgs.size(), 1);
        EXPECT_EQ(mockKillCommands.size(), 0);
    }

    TEST_F(TeamMgrTest, testProcessCleanupAfterAddLag)
    {
        swss::TeamMgr teammgr(m_config_db.get(), m_app_db.get(), m_state_db.get(), cfg_lag_tables);
        swss::Table cfg_lag_table = swss::Table(m_config_db.get(), CFG_LAG_TABLE_NAME);
        cfg_lag_table.set("PortChannel495", { { "admin_status", "up" },
                                            { "mtu", "9100" },
                                            { "lacp_key", "auto" },
                                            { "min_links", "2" } });
        teammgr.addExistingData(&cfg_lag_table);
        teammgr.doTask();
        ASSERT_EQ(mockCallArgs.size(), 3);
        ASSERT_NE(mockCallArgs.front().find("/usr/bin/teamd -r -t PortChannel495"), std::string::npos);
        teammgr.cleanTeamProcesses();
        EXPECT_EQ(mockKillCommands.size(), 2);
        EXPECT_EQ(mockKillCommands.front().first, 5678);
        EXPECT_EQ(mockKillCommands.front().second, SIGTERM);
    }

    TEST_F(TeamMgrTest, testProcessPidFileMissingDuringCleanup)
    {
        swss::TeamMgr teammgr(m_config_db.get(), m_app_db.get(), m_state_db.get(), cfg_lag_tables);
        swss::Table cfg_lag_table = swss::Table(m_config_db.get(), CFG_LAG_TABLE_NAME);
        cfg_lag_table.set("PortChannel198", { { "admin_status", "up" },
                                            { "mtu", "9100" },
                                            { "fallback", "true" },
                                            { "lacp_key", "auto" },
                                            { "min_links", "1" } });
        teammgr.addExistingData(&cfg_lag_table);
        teammgr.doTask();
        ASSERT_NE(mockCallArgs.size(), 0);
        EXPECT_NE(mockCallArgs.front().find("/usr/bin/teamd -r -t PortChannel198"), std::string::npos);
        EXPECT_EQ(mockCallArgs.size(), 3);
        teammgr.cleanTeamProcesses();
        EXPECT_EQ(mockKillCommands.size(), 0);
    }

    TEST_F(TeamMgrTest, testSleepDuringCleanup)
    {
        swss::TeamMgr teammgr(m_config_db.get(), m_app_db.get(), m_state_db.get(), cfg_lag_tables);
        swss::Table cfg_lag_table = swss::Table(m_config_db.get(), CFG_LAG_TABLE_NAME);
        for (int i = 600; i < 620; i++)
        {
            cfg_lag_table.set(std::string("PortChannel") + std::to_string(i), { { "admin_status", "up" },
                    { "mtu", "9100" },
                    { "lacp_key", "auto" } });
        }
        teammgr.addExistingData(&cfg_lag_table);
        teammgr.doTask();
        ASSERT_EQ(mockCallArgs.size(), 60);
        std::chrono::steady_clock::time_point begin = std::chrono::steady_clock::now();
        teammgr.cleanTeamProcesses();
        std::chrono::steady_clock::time_point end = std::chrono::steady_clock::now();
        EXPECT_EQ(mockKillCommands.size(), 0);
        EXPECT_GE(std::chrono::duration_cast<std::chrono::milliseconds>(end - begin).count(), 200);
    }

    TEST_F(TeamMgrTest, testAddStaticLagUsesLoadbalanceRunner)
    {
        swss::TeamMgr teammgr(m_config_db.get(), m_app_db.get(), m_state_db.get(), cfg_lag_tables);
        swss::Table cfg_lag_table = swss::Table(m_config_db.get(), CFG_LAG_TABLE_NAME);
        cfg_lag_table.set("PortChannel1", { { "admin_status", "up" },
                                            { "mtu", "9100" },
                                            { "lag_type", "static" } });
        teammgr.addExistingData(&cfg_lag_table);
        teammgr.doTask();
        ASSERT_EQ(mockCallArgs.size(), 3);
        EXPECT_NE(mockCallArgs.front().find("/usr/bin/teamd -r -t PortChannel1"), std::string::npos);
        EXPECT_NE(mockCallArgs.front().find("\"name\":\"loadbalance\""), std::string::npos);
        EXPECT_EQ(mockCallArgs.front().find("\"name\":\"lacp\""), std::string::npos);
        EXPECT_EQ(mockCallArgs.front().find("\"active\""), std::string::npos);
        EXPECT_EQ(mockCallArgs.front().find("fallback"), std::string::npos);
        EXPECT_EQ(mockCallArgs.front().find("fast_rate"), std::string::npos);

        // A static member is enslaved with a well-formed port config that
        // carries no LACP fields.
        swss::Table cfg_lag_member_table = swss::Table(m_config_db.get(), CFG_LAG_MEMBER_TABLE_NAME);
        cfg_lag_member_table.set("PortChannel1|Ethernet0", { { "NULL", "NULL" } });
        swss::Table state_port_table = swss::Table(m_state_db.get(), STATE_PORT_TABLE_NAME);
        state_port_table.set("Ethernet0", { { "state", "ok" } });
        teammgr.addExistingData(&cfg_lag_member_table);
        teammgr.addExistingData(&state_port_table);
        teammgr.doTask();
        std::string member_cmd;
        for (auto cmd : mockCallArgs)
        {
            if (cmd.find("port add") != std::string::npos)
            {
                member_cmd = cmd;
            }
        }
        EXPECT_NE(member_cmd.find("port config update \"Ethernet0\" '{\"link_watch\""), std::string::npos);
        EXPECT_EQ(member_cmd.find("lacp_key"), std::string::npos);
        EXPECT_EQ(member_cmd.find("lacp_prio"), std::string::npos);
        EXPECT_NE(member_cmd.find("port add \"Ethernet0\""), std::string::npos);
    }

    TEST_F(TeamMgrTest, testAddLagWithPassiveModeAndSystemPriority)
    {
        swss::TeamMgr teammgr(m_config_db.get(), m_app_db.get(), m_state_db.get(), cfg_lag_tables);
        swss::Table cfg_lag_table = swss::Table(m_config_db.get(), CFG_LAG_TABLE_NAME);
        cfg_lag_table.set("PortChannel2", { { "admin_status", "up" },
                                            { "mtu", "9100" },
                                            { "lacp_mode", "passive" },
                                            { "system_priority", "100" } });
        teammgr.addExistingData(&cfg_lag_table);
        teammgr.doTask();
        ASSERT_EQ(mockCallArgs.size(), 3);
        EXPECT_NE(mockCallArgs.front().find("/usr/bin/teamd -r -t PortChannel2"), std::string::npos);
        EXPECT_NE(mockCallArgs.front().find("\"name\":\"lacp\""), std::string::npos);
        EXPECT_NE(mockCallArgs.front().find("\"active\":false"), std::string::npos);
        EXPECT_NE(mockCallArgs.front().find("\"sys_prio\":100"), std::string::npos);
    }

    TEST_F(TeamMgrTest, testAddLagDefaultsKeptForUnchangedConfig)
    {
        swss::TeamMgr teammgr(m_config_db.get(), m_app_db.get(), m_state_db.get(), cfg_lag_tables);
        swss::Table cfg_lag_table = swss::Table(m_config_db.get(), CFG_LAG_TABLE_NAME);
        cfg_lag_table.set("PortChannel3", { { "admin_status", "up" },
                                            { "mtu", "9100" },
                                            { "min_links", "2" },
                                            { "fast_rate", "true" } });
        teammgr.addExistingData(&cfg_lag_table);
        teammgr.doTask();
        ASSERT_EQ(mockCallArgs.size(), 3);
        EXPECT_NE(mockCallArgs.front().find("/usr/bin/teamd -r -t PortChannel3"), std::string::npos);
        // Default lacp+active JSON is unchanged.
        EXPECT_NE(mockCallArgs.front().find("\"active\":true,\"name\":\"lacp\""), std::string::npos);
        EXPECT_NE(mockCallArgs.front().find("\"min_ports\":2"), std::string::npos);
        EXPECT_NE(mockCallArgs.front().find("\"fast_rate\":true"), std::string::npos);
        EXPECT_EQ(mockCallArgs.front().find("sys_prio"), std::string::npos);
    }

    TEST_F(TeamMgrTest, testStaticLagRejectsLacpOnlyParams)
    {
        swss::TeamMgr teammgr(m_config_db.get(), m_app_db.get(), m_state_db.get(), cfg_lag_tables);
        swss::Table cfg_lag_table = swss::Table(m_config_db.get(), CFG_LAG_TABLE_NAME);
        cfg_lag_table.set("PortChannel4", { { "admin_status", "up" },
                                            { "mtu", "9100" },
                                            { "lag_type", "static" },
                                            { "fallback", "true" } });
        cfg_lag_table.set("PortChannel5", { { "admin_status", "up" },
                                            { "mtu", "9100" },
                                            { "lag_type", "static" },
                                            { "fast_rate", "true" } });
        cfg_lag_table.set("PortChannel6", { { "admin_status", "up" },
                                            { "mtu", "9100" },
                                            { "lag_type", "static" },
                                            { "lacp_mode", "passive" } });
        cfg_lag_table.set("PortChannel7", { { "admin_status", "up" },
                                            { "mtu", "9100" },
                                            { "lag_type", "static" },
                                            { "system_priority", "100" } });
        teammgr.addExistingData(&cfg_lag_table);
        teammgr.doTask();
        ASSERT_EQ(mockCallArgs.size(), 0);
    }

    TEST_F(TeamMgrTest, testAddLagRejectsInvalidLagFields)
    {
        swss::TeamMgr teammgr(m_config_db.get(), m_app_db.get(), m_state_db.get(), cfg_lag_tables);
        swss::Table cfg_lag_table = swss::Table(m_config_db.get(), CFG_LAG_TABLE_NAME);
        cfg_lag_table.set("PortChannel8", { { "admin_status", "up" },
                                            { "mtu", "9100" },
                                            { "lag_type", "on" } });
        cfg_lag_table.set("PortChannel9", { { "admin_status", "up" },
                                            { "mtu", "9100" },
                                            { "lacp_mode", "fast" } });
        cfg_lag_table.set("PortChannel10", { { "admin_status", "up" },
                                             { "mtu", "9100" },
                                             { "system_priority", "99999" } });
        cfg_lag_table.set("PortChannel11", { { "admin_status", "up" },
                                             { "mtu", "9100" },
                                             { "system_priority", "abc" } });
        cfg_lag_table.set("PortChannel12", { { "admin_status", "up" },
                                             { "mtu", "9100" },
                                             { "max_members", "128" } });
        cfg_lag_table.set("PortChannel13", { { "admin_status", "up" },
                                             { "mtu", "9100" },
                                             { "max_members", "1" },
                                             { "min_links", "2" } });
        teammgr.addExistingData(&cfg_lag_table);
        teammgr.doTask();
        ASSERT_EQ(mockCallArgs.size(), 0);
    }

    TEST_F(TeamMgrTest, testAddLagMemberRespectsMaxMembers)
    {
        swss::TeamMgr teammgr(m_config_db.get(), m_app_db.get(), m_state_db.get(), cfg_lag_tables);
        swss::Table cfg_lag_table = swss::Table(m_config_db.get(), CFG_LAG_TABLE_NAME);
        cfg_lag_table.set("PortChannel14", { { "admin_status", "up" },
                                             { "mtu", "9100" },
                                             { "max_members", "1" } });
        swss::Table cfg_lag_member_table = swss::Table(m_config_db.get(), CFG_LAG_MEMBER_TABLE_NAME);
        cfg_lag_member_table.set("PortChannel14|Ethernet0", { { "port_priority", "64" } });
        cfg_lag_member_table.set("PortChannel14|Ethernet4", { { "NULL", "NULL" } });

        swss::Table state_port_table = swss::Table(m_state_db.get(), STATE_PORT_TABLE_NAME);
        state_port_table.set("Ethernet0", { { "state", "ok" } });
        state_port_table.set("Ethernet4", { { "state", "ok" } });
        swss::Table state_lag_table = swss::Table(m_state_db.get(), STATE_LAG_TABLE_NAME);
        state_lag_table.set("PortChannel14", { { "state", "ok" } });

        teammgr.addExistingData(&cfg_lag_table);
        teammgr.addExistingData(&cfg_lag_member_table);
        teammgr.addExistingData(&state_port_table);
        teammgr.doTask();

        int port_add_count = 0;
        for (auto cmd : mockCallArgs)
        {
            if (cmd.find("port add") != std::string::npos)
            {
                port_add_count++;
                // Only the first member may be added; it carries the
                // configured port priority in the port config.
                EXPECT_NE(cmd.find("port add \"Ethernet0\""), std::string::npos);
                EXPECT_NE(cmd.find("\"lacp_prio\":64"), std::string::npos);
            }
        }
        ASSERT_EQ(port_add_count, 1);
        for (auto cmd : mockCallArgs)
        {
            EXPECT_EQ(cmd.find("port add \"Ethernet4\""), std::string::npos);
        }
    }
}
