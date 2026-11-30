#include "exec.h"
#include "teammgr.h"
#include "logger.h"
#include "shellcmd.h"
#include "tokenize.h"
#include "warm_restart.h"
#include "portmgr.h"
#include <swss/redisutility.h>

#include <algorithm>
#include <iostream>
#include <fstream>
#include <sstream>
#include <thread>

#include <net/if.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <sys/types.h>
#include <signal.h>


using namespace std;
using namespace swss;


TeamMgr::TeamMgr(DBConnector *confDb, DBConnector *applDb, DBConnector *statDb,
        const vector<TableConnector> &tables) :
    Orch(tables),
    m_cfgMetadataTable(confDb, CFG_DEVICE_METADATA_TABLE_NAME),
    m_cfgPortTable(confDb, CFG_PORT_TABLE_NAME),
    m_cfgLagTable(confDb, CFG_LAG_TABLE_NAME),
    m_cfgLagMemberTable(confDb, CFG_LAG_MEMBER_TABLE_NAME),
    m_appPortTable(applDb, APP_PORT_TABLE_NAME),
    m_appLagTable(applDb, APP_LAG_TABLE_NAME),
    m_statePortTable(statDb, STATE_PORT_TABLE_NAME),
    m_stateLagTable(statDb, STATE_LAG_TABLE_NAME),
    m_stateMACsecIngressSATable(statDb, STATE_MACSEC_INGRESS_SA_TABLE_NAME)
{
    SWSS_LOG_ENTER();

    // Clean up state database LAG entries
    vector<string> keys;
    m_stateLagTable.getKeys(keys);

    for (auto alias : keys)
    {
        m_stateLagTable.del(alias);
    }

    // Get the MAC address from configuration database
    vector<FieldValueTuple> fvs;
    m_cfgMetadataTable.get("localhost", fvs);
    auto it = find_if(fvs.begin(), fvs.end(), [](const FieldValueTuple &fv) {
            return fv.first == "mac";
            });

    if (it == fvs.end())
    {
        throw runtime_error("Failed to get MAC address from configuration database");
    }

    m_mac = MacAddress(it->second);
}

bool TeamMgr::isPortStateOk(const string &alias)
{
    SWSS_LOG_ENTER();

    vector<FieldValueTuple> temp;

    if (!m_statePortTable.get(alias, temp))
    {
        SWSS_LOG_INFO("Port %s is not ready", alias.c_str());
        return false;
    }

    auto state_opt = swss::fvsGetValue(temp, "state", true);
    if (!state_opt)
    {
        SWSS_LOG_INFO("Port %s is not ready", alias.c_str());
        return false;
    }

    return true;
}

bool TeamMgr::isLagStateOk(const string &alias)
{
    SWSS_LOG_ENTER();

    vector<FieldValueTuple> temp;

    if (!m_stateLagTable.get(alias, temp))
    {
        SWSS_LOG_INFO("Lag %s is not ready", alias.c_str());
        return false;
    }

    return true;
}

bool TeamMgr::isMACsecAttached(const std::string &port)
{
    SWSS_LOG_ENTER();

    vector<FieldValueTuple> temp;

    if (!m_cfgPortTable.get(port, temp))
    {
        SWSS_LOG_INFO("Port %s is not ready", port.c_str());
        return false;
    }

    auto macsec_opt = swss::fvsGetValue(temp, "macsec", true);
    if (!macsec_opt || macsec_opt->empty())
    {
        SWSS_LOG_INFO("MACsec isn't setted on the port %s", port.c_str());
        return false;
    }

    return true;
}

bool TeamMgr::isMACsecIngressSAOk(const std::string &port)
{
    SWSS_LOG_ENTER();

    vector<string> keys;
    m_stateMACsecIngressSATable.getKeys(keys);

    for (auto key: keys)
    {
        auto tokens = tokenize(key, state_db_key_delimiter);
        auto interface = tokens[0];

        if (port == interface)
        {
            SWSS_LOG_NOTICE(" MACsec is ready on the port %s", port.c_str());
            return true;
        }
    }

    SWSS_LOG_INFO("MACsec is NOT ready on the port %s", port.c_str());
    return false;
}

void TeamMgr::doTask(Consumer &consumer)
{
    SWSS_LOG_ENTER();

    auto table = consumer.getTableName();

    SWSS_LOG_INFO("Get task from table %s", table.c_str());

    if (table == CFG_LAG_TABLE_NAME)
    {
        doLagTask(consumer);
    }
    else if (table == CFG_LAG_MEMBER_TABLE_NAME)
    {
        doLagMemberTask(consumer);
    }
    else if (table == STATE_PORT_TABLE_NAME)
    {
        doPortUpdateTask(consumer);
    }
}

void TeamMgr::cleanTeamProcesses()
{
    SWSS_LOG_ENTER();
    SWSS_LOG_NOTICE("Cleaning up LAGs during shutdown...");

    std::unordered_map<std::string, int> aliasPidMap;

    for (const auto& alias: m_lagList)
    {
        pid_t pid;
        // Sleep for 10 milliseconds so as to not overwhelm the netlink
        // socket buffers with events about interfaces going down
        std::this_thread::sleep_for(std::chrono::milliseconds(10));

        try
        {
            ifstream pidFile("/var/run/teamd/" + alias + ".pid");
            if (pidFile.is_open())
            {
                pidFile >> pid;
                aliasPidMap[alias] = pid;
                SWSS_LOG_INFO("Read port channel %s pid %d", alias.c_str(), pid);
            }
            else
            {
                SWSS_LOG_NOTICE("Unable to read pid file for %s, skipping...", alias.c_str());
                continue;
            }
        }
        catch (const std::exception &e)
        {
            // Handle Warm/Fast reboot scenario
            SWSS_LOG_NOTICE("Skipping non-existent port channel %s pid...", alias.c_str());
            continue;
        }

        if (kill(pid, SIGTERM))
        {
            SWSS_LOG_ERROR("Failed to send SIGTERM to port channel %s pid %d: %s", alias.c_str(), pid, strerror(errno));
            aliasPidMap.erase(alias);
        }
        else
        {
            SWSS_LOG_NOTICE("Sent SIGTERM to port channel %s pid %d", alias.c_str(), pid);
        }
    }

    for (const auto& cit: aliasPidMap)
    {
        const auto &alias = cit.first;
        const auto &pid = cit.second;

        SWSS_LOG_NOTICE("Waiting for port channel %s pid %d to stop...", alias.c_str(), pid);

        while (!kill(pid, 0))
        {
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
    }

    SWSS_LOG_NOTICE("LAGs cleanup is done");
}

void TeamMgr::doLagTask(Consumer &consumer)
{
    SWSS_LOG_ENTER();

    auto it = consumer.m_toSync.begin();
    while (it != consumer.m_toSync.end())
    {
        KeyOpFieldsValuesTuple t = it->second;

        string alias = kfvKey(t);
        string op = kfvOp(t);

        if (op == SET_COMMAND)
        {
            int min_links = 0;
            bool fallback = false;
            bool fast_rate = false;
            string admin_status = DEFAULT_ADMIN_STATUS_STR;
            string mtu = DEFAULT_MTU_STR;
            string learn_mode;
            string tpid;
            string lag_type;
            string lacp_mode;
            string system_priority;
            string max_members;

            for (auto i : kfvFieldsValues(t))
            {
                // min_links and fallback attributes cannot be changed
                // after the LAG is created.
                if (fvField(i) == "min_links")
                {
                    min_links = stoi(fvValue(i));
                    SWSS_LOG_INFO("Get min_links value %d", min_links);
                }
                else if (fvField(i) == "fallback")
                {
                    fallback = fvValue(i) == "true";
                    SWSS_LOG_INFO("Get fallback option %s",
                            fallback ? "true" : "false");
                }
                else if (fvField(i) == "lag_type")
                {
                    lag_type = fvValue(i);
                    SWSS_LOG_INFO("Get lag_type %s", lag_type.c_str());
                }
                else if (fvField(i) == "lacp_mode")
                {
                    lacp_mode = fvValue(i);
                    SWSS_LOG_INFO("Get lacp_mode %s", lacp_mode.c_str());
                }
                else if (fvField(i) == "system_priority")
                {
                    system_priority = fvValue(i);
                    SWSS_LOG_INFO("Get system_priority %s", system_priority.c_str());
                }
                else if (fvField(i) == "max_members")
                {
                    max_members = fvValue(i);
                    SWSS_LOG_INFO("Get max_members %s", max_members.c_str());
                }
                else if (fvField(i) == "admin_status")
                {
                    admin_status = fvValue(i);;
                    SWSS_LOG_INFO("Get admin_status %s",
                            admin_status.c_str());
                }
                else if (fvField(i) == "mtu")
                {
                    mtu = fvValue(i);
                    SWSS_LOG_INFO("Get MTU %s", mtu.c_str());
                }
                else if (fvField(i) == "learn_mode")
                {
                    learn_mode = fvValue(i);
                    SWSS_LOG_INFO("Get learn_mode %s",
                            learn_mode.c_str());
                }
                else if (fvField(i) == "tpid")
                {
                    tpid = fvValue(i);
                    SWSS_LOG_INFO("Get TPID %s", tpid.c_str());
                }
                else if (fvField(i) == "fast_rate")
                {
                    fast_rate = fvValue(i) == "true";
                    SWSS_LOG_INFO("Get fast_rate `%s`",
                                  fast_rate ? "true" : "false");
                }
            }

            // Validate the LAG type, LACP mode, priorities and member limit.
            // Invalid or mutually exclusive combinations are rejected and the
            // entry is dropped instead of starting teamd with a broken setup.
            bool is_static = false;
            bool lacp_active = true;
            int sys_prio = -1;
            int max_mem = -1;
            bool cfg_valid = true;

            if (!lag_type.empty() && lag_type != "lacp" && lag_type != "static")
            {
                SWSS_LOG_ERROR("Port channel %s has invalid lag_type %s, expected lacp|static",
                        alias.c_str(), lag_type.c_str());
                cfg_valid = false;
            }
            else if (lag_type == "static")
            {
                is_static = true;
                if (fallback)
                {
                    SWSS_LOG_ERROR("Port channel %s: fallback is not allowed with lag_type static",
                            alias.c_str());
                    cfg_valid = false;
                }
                if (fast_rate)
                {
                    SWSS_LOG_ERROR("Port channel %s: fast_rate is not allowed with lag_type static",
                            alias.c_str());
                    cfg_valid = false;
                }
                if (!lacp_mode.empty())
                {
                    SWSS_LOG_ERROR("Port channel %s: lacp_mode is not allowed with lag_type static",
                            alias.c_str());
                    cfg_valid = false;
                }
                if (!system_priority.empty())
                {
                    SWSS_LOG_ERROR("Port channel %s: system_priority is not allowed with lag_type static",
                            alias.c_str());
                    cfg_valid = false;
                }
            }
            if (!lacp_mode.empty() && lacp_mode != "active" && lacp_mode != "passive")
            {
                SWSS_LOG_ERROR("Port channel %s has invalid lacp_mode %s, expected active|passive",
                        alias.c_str(), lacp_mode.c_str());
                cfg_valid = false;
            }
            else if (lacp_mode == "passive")
            {
                lacp_active = false;
            }
            if (!system_priority.empty() && !parseU16(system_priority, sys_prio))
            {
                SWSS_LOG_ERROR("Port channel %s has invalid system_priority %s, expected 0-65535",
                        alias.c_str(), system_priority.c_str());
                cfg_valid = false;
            }
            if (!max_members.empty() && !parseU16(max_members, max_mem))
            {
                SWSS_LOG_ERROR("Port channel %s has invalid max_members %s, expected 1-64",
                        alias.c_str(), max_members.c_str());
                cfg_valid = false;
            }
            if (max_mem >= 0)
            {
                if (max_mem < 1 || max_mem > LAG_SKU_MAX_MEMBERS)
                {
                    SWSS_LOG_ERROR("Port channel %s max_members %d is out of range 1-%d",
                            alias.c_str(), max_mem, LAG_SKU_MAX_MEMBERS);
                    cfg_valid = false;
                }
                else if (min_links > max_mem)
                {
                    SWSS_LOG_ERROR("Port channel %s min_links %d exceeds max_members %d",
                            alias.c_str(), min_links, max_mem);
                    cfg_valid = false;
                }
            }
            if (!cfg_valid)
            {
                SWSS_LOG_ERROR("Rejecting port channel %s due to invalid LAG configuration",
                        alias.c_str());
                it = consumer.m_toSync.erase(it);
                continue;
            }

            if (m_lagList.find(alias) == m_lagList.end())
            {
                if (addLag(alias, min_links, fallback, fast_rate, is_static, lacp_active, sys_prio) == task_need_retry)
                {
                    // If LAG creation fails, we need to clean up any potentially orphaned teamd processes
                    removeLag(alias);
                    it++;
                    continue;
                }

                m_lagList.insert(alias);
            }

            setLagAdminStatus(alias, admin_status);
            setLagMtu(alias, mtu);
            if (!learn_mode.empty())
            {
                setLagLearnMode(alias, learn_mode);
                SWSS_LOG_NOTICE("Configure %s MAC learn mode to %s", alias.c_str(), learn_mode.c_str());
            }
            if (!tpid.empty())
            {
                setLagTpid(alias, tpid);
                SWSS_LOG_NOTICE("Configure %s TPID to %s", alias.c_str(), tpid.c_str());
            }
        }
        else if (op == DEL_COMMAND)
        {
            if (m_lagList.find(alias) != m_lagList.end())
            {
                removeLag(alias);
                m_lagList.erase(alias);
            }
        }

        it = consumer.m_toSync.erase(it);
    }
}

void TeamMgr::doLagMemberTask(Consumer &consumer)
{
    SWSS_LOG_ENTER();

    auto it = consumer.m_toSync.begin();
    while (it != consumer.m_toSync.end())
    {
        KeyOpFieldsValuesTuple t = it->second;

        auto tokens = tokenize(kfvKey(t), config_db_key_delimiter);
        auto lag = tokens[0];
        auto member = tokens[1];

        auto op = kfvOp(t);

        if (op == SET_COMMAND)
        {
            if (!isPortStateOk(member) || !isLagStateOk(lag))
            {
                it++;
                continue;
            }
            if (isMACsecAttached(member) && !isMACsecIngressSAOk(member))
            {
                it++;
                continue;
            }
            if (addLagMember(lag, member) == task_need_retry)
            {
                it++;
                continue;
            }
        }
        else if (op == DEL_COMMAND)
        {
            removeLagMember(lag, member);
        }

        it = consumer.m_toSync.erase(it);
    }
}

bool TeamMgr::checkPortIffUp(const string &port)
{
    SWSS_LOG_ENTER();

    struct ifreq ifr;
    memcpy(ifr.ifr_name, port.c_str(), strlen(port.c_str()));
    ifr.ifr_name[strlen(port.c_str())] = 0;

    int fd = socket(AF_UNIX, SOCK_DGRAM, 0);
    if (fd == -1 || ioctl(fd, SIOCGIFFLAGS, &ifr) == -1)
    {
        SWSS_LOG_ERROR("Failed to get port %s flags", port.c_str());
        if (fd != -1)
        {
            close(fd);
        }
        return false;
    }

    SWSS_LOG_INFO("Get port %s flags %i", port.c_str(), ifr.ifr_flags);
    close(fd);
    return ifr.ifr_flags & IFF_UP;
}

bool TeamMgr::isPortEnslaved(const string &port)
{
    SWSS_LOG_ENTER();

    struct stat buf;
    string path = "/sys/class/net/" + port + "/master";

    return lstat(path.c_str(), &buf) == 0;
}

bool TeamMgr::findPortMaster(string &master, const string &port)
{
    SWSS_LOG_ENTER();

    vector<string> keys;
    m_cfgLagMemberTable.getKeys(keys);

    for (auto key: keys)
    {
        auto tokens = tokenize(key, config_db_key_delimiter);
        auto lag = tokens[0];
        auto member = tokens[1];

        if (port == member)
        {
            master = lag;
            return true;
        }
    }

    return false;
}

// When a port gets removed and created again, notification is triggered
// when state dabatabase gets updated. In this situation, the port needs
// to be enslaved into the LAG again.
void TeamMgr::doPortUpdateTask(Consumer &consumer)
{
    SWSS_LOG_ENTER();

    auto it = consumer.m_toSync.begin();
    while (it != consumer.m_toSync.end())
    {
        KeyOpFieldsValuesTuple t = it->second;

        auto alias = kfvKey(t);
        auto op = kfvOp(t);

        if (op == SET_COMMAND)
        {
            SWSS_LOG_INFO("Received port %s state update", alias.c_str());

            string lag;
            if (findPortMaster(lag, alias))
            {
                if (isMACsecAttached(alias) && !isMACsecIngressSAOk(alias))
                {
                    it++;
                    SWSS_LOG_INFO("MACsec is NOT ready on the port %s", alias.c_str());
                    continue;
                }

                if (addLagMember(lag, alias) == task_need_retry)
                {
                    it++;
                    continue;
                }
            }
        }
        else if (op == DEL_COMMAND)
        {
            SWSS_LOG_INFO("Received port %s state removal", alias.c_str());
        }

        it = consumer.m_toSync.erase(it);
    }
}

bool TeamMgr::setLagAdminStatus(const string &alias, const string &admin_status)
{
    SWSS_LOG_ENTER();

    stringstream cmd;
    string res;

    // ip link set dev <port_channel_name> [up|down]
    cmd << IP_CMD << " link set dev " << shellquote(alias) << " " << shellquote(admin_status);
    EXEC_WITH_ERROR_THROW(cmd.str(), res);

    SWSS_LOG_NOTICE("Set port channel %s admin status to %s",
            alias.c_str(), admin_status.c_str());

    return true;
}

bool TeamMgr::setLagMtu(const string &alias, const string &mtu)
{
    SWSS_LOG_ENTER();

    stringstream cmd;
    string res;

    // ip link set dev <port_channel_name> mtu <mtu_value>
    cmd << IP_CMD << " link set dev " << shellquote(alias) << " mtu " << shellquote(mtu);
    EXEC_WITH_ERROR_THROW(cmd.str(), res);

    vector<FieldValueTuple> fvs;
    FieldValueTuple fv("mtu", mtu);
    fvs.push_back(fv);
    m_appLagTable.set(alias, fvs);

    vector<string> keys;
    m_cfgLagMemberTable.getKeys(keys);

    for (auto key : keys)
    {
        auto tokens = tokenize(key, config_db_key_delimiter);
        auto lag = tokens[0];
        auto member = tokens[1];

        if (alias == lag)
        {
            m_appPortTable.set(member, fvs);
        }
    }

    SWSS_LOG_NOTICE("Set port channel %s MTU to %s",
            alias.c_str(), mtu.c_str());

    return true;
}

bool TeamMgr::setLagTpid(const string &alias, const string &tpid)
{
    SWSS_LOG_ENTER();

    vector<FieldValueTuple> fvs;
    FieldValueTuple fv("tpid", tpid);
    fvs.push_back(fv);
    m_appLagTable.set(alias, fvs);

    SWSS_LOG_NOTICE("Set port channel %s TPID to %s", alias.c_str(), tpid.c_str());

    return true;
}


bool TeamMgr::setLagLearnMode(const string &alias, const string &learn_mode)
{
    // Set the port MAC learn mode in application database
    vector<FieldValueTuple> fvs;
    FieldValueTuple fv("learn_mode", learn_mode);
    fvs.push_back(fv);
    m_appLagTable.set(alias, fvs);

    return true;
}

bool TeamMgr::parseU16(const string &value, int &result)
{
    try
    {
        int parsed = stoi(value);
        if (parsed < 0 || parsed > 65535)
        {
            return false;
        }
        result = parsed;
        return true;
    }
    catch (const exception &e)
    {
        return false;
    }
}

task_process_status TeamMgr::addLag(const string &alias, int min_links, bool fallback, bool fast_rate,
                                    bool is_static, bool lacp_active, int system_priority)
{
    SWSS_LOG_ENTER();

    stringstream cmd;
    string res;

    stringstream conf;

    const string dump_path = "/var/warmboot/teamd/";
    MacAddress mac_boot = m_mac;

    // set portchannel mac same with mac before warmStart, when warmStart and there
    // is a file written by teamd.
    ifstream aliasfile(dump_path + alias);
    if (WarmStart::isWarmStart() && aliasfile.is_open())
    {
        const int partner_system_id_offset = 40;
        string line;

        while (getline(aliasfile, line))
        {
            ifstream memberfile(dump_path + line, ios::binary);
            uint8_t mac_temp[ETHER_ADDR_LEN] = {0};
            uint8_t null_mac[ETHER_ADDR_LEN] = {0};

            if (!memberfile.is_open())
                continue;

            memberfile.seekg(partner_system_id_offset, std::ios::beg);
            memberfile.read(reinterpret_cast<char*>(mac_temp), ETHER_ADDR_LEN);

            /* During negotiation stage partner info of pdu is empty , skip it */
            if (memcmp(mac_temp, null_mac, ETHER_ADDR_LEN) == 0)
                continue;

            mac_boot = MacAddress(mac_temp);
            break;
        }
    }

    conf << "'{\"device\":\"" << alias << "\","
         << "\"hwaddr\":\"" << mac_boot.to_string() << "\","
         << "\"runner\":{";

    if (is_static)
    {
        // Manual bundling without LACP: the libteam loadbalance runner
        // forwards on any up port, no negotiation.
        conf << "\"name\":\"loadbalance\"";
    }
    else
    {
        conf << "\"active\":" << (lacp_active ? "true" : "false")
             << ",\"name\":\"lacp\"";
        if (system_priority >= 0)
        {
            conf << ",\"sys_prio\":" << system_priority;
        }
    }

    if (min_links != 0)
    {
        conf << ",\"min_ports\":" << min_links;
    }

    // The LACP-only runner options; rejected earlier for static LAGs.
    if (fallback)
    {
        conf << ",\"fallback\":true";
    }

    if (fast_rate)
    {
        conf << ",\"fast_rate\":true";
    }

    conf << "}}'";

    SWSS_LOG_INFO("Port channel %s teamd configuration: %s",
            alias.c_str(), conf.str().c_str());

    string warmstart_flag = WarmStart::isWarmStart() ? " -w -o" : " -r";

    cmd << TEAMD_CMD
        << warmstart_flag
        << " -t " << alias
        << " -c " << conf.str()
        << " -L " << dump_path
        << " -g -d";

    if (exec(cmd.str(), res) != 0)
    {
        SWSS_LOG_INFO("Failed to start port channel %s with teamd, retry...",
                alias.c_str());
        return task_need_retry;
    }

    SWSS_LOG_NOTICE("Start port channel %s with teamd", alias.c_str());

    return task_success;
}

bool TeamMgr::removeLag(const string &alias)
{
    SWSS_LOG_ENTER();

    pid_t pid;

    {
        ifstream pidfile("/var/run/teamd/" + alias + ".pid");
        if (pidfile.is_open())
        {
            pidfile >> pid;
            SWSS_LOG_INFO("Read port channel %s pid %d", alias.c_str(), pid);
        }
        else
        {
            SWSS_LOG_NOTICE("Failed to remove non-existent port channel %s pid...", alias.c_str());
            return false;
        }
    }

    if (kill(pid, SIGTERM))
    {
        SWSS_LOG_ERROR("Failed to send SIGTERM to port channel %s pid %d: %s", alias.c_str(), pid, strerror(errno));
        return false;
    }

    SWSS_LOG_NOTICE("Stop port channel %s", alias.c_str());

    return true;
}

// Port-channel names are in the pattern of "PortChannel####"
//
// The LACP key could be generated in 3 ways based on the value in config DB:
//      1. "auto" - LACP key is extracted from the port-channel name and is set to be the number at the end of the port-channel name
//                  We are adding 1 at the beginning to avoid LACP key collisions between similar LACP keys e.g. PortChannel10 and PortChannel010.
//      2. n -      LACP key will be n.
//      3. "" -     LACP key will be 0 - exists for backward compatibility.
uint16_t TeamMgr::generateLacpKey(const string& lag)
{
    vector <FieldValueTuple> fvs;
    m_cfgLagTable.get(lag, fvs);

    auto it = find_if(fvs.begin(), fvs.end(), [](const FieldValueTuple& fv)
    {
        return fv.first == "lacp_key";
    });
    string lacp_key;
    if (it != fvs.end())
    {
        lacp_key = it->second;
        if (!lacp_key.empty())
        {
            try
            {
                if (lacp_key == "auto")
                {
                    return static_cast<uint16_t>(std::stoul("1" + lag.substr(lag.find_first_of("0123456789"))));
                }
                else
                {
                    return static_cast<uint16_t>(std::stoul(lacp_key));
                }
            }
            catch (const std::exception& e)
            {
                SWSS_LOG_THROW("Failed to parse LACP key %s for port channel %s", lacp_key.c_str(), lag.c_str());
            }
        }
        else
        {
            return 0;
        }
    }
    return 0;
}

// Once a port is enslaved into a port channel, the port's MTU will
// be inherited from the master's MTU while the port's admin status
// will still be controlled separately.
task_process_status TeamMgr::addLagMember(const string &lag, const string &member)
{
    SWSS_LOG_ENTER();

    stringstream cmd;
    string res;

    // If port was already deleted, ignore this operation
    cmd << IP_CMD << " link show " << shellquote(member);
    if (exec(cmd.str(), res) != 0)
    {
	SWSS_LOG_WARN("Unable to find port %s", member.c_str());
	return task_ignore;
    }

    // If port is already enslaved, ignore this operation
    // TODO: check the current master if it is the same as to be configured
    if (isPortEnslaved(member))
    {
        return task_ignore;
    }

    // Enforce the member limit: effective_max is the configured
    // PORTCHANNEL.max_members (bounded by the SKU capability constant), or
    // the SKU capability constant when max_members is not configured. Only
    // members actually enslaved into this PortChannel are counted, so a
    // (re)loaded configuration that is over-subscribed keeps its first
    // effective_max members instead of rejecting all of them.
    {
        int effective_max = LAG_SKU_MAX_MEMBERS;

        vector<FieldValueTuple> lag_fvs;
        m_cfgLagTable.get(lag, lag_fvs);
        for (auto &fv : lag_fvs)
        {
            if (fv.first == "max_members")
            {
                int user_max = 0;
                if (parseU16(fv.second, user_max) && user_max >= 1)
                {
                    effective_max = min(user_max, (int)LAG_SKU_MAX_MEMBERS);
                }
            }
        }

        int member_count = 0;
        vector<string> keys;
        m_cfgLagMemberTable.getKeys(keys);
        for (auto key : keys)
        {
            auto tokens = tokenize(key, config_db_key_delimiter);
            if (tokens.size() == 2 && tokens[0] == lag && tokens[1] != member &&
                    isPortEnslaved(tokens[1]))
            {
                member_count++;
            }
        }

        if (member_count >= effective_max)
        {
            SWSS_LOG_ERROR("Rejecting member %s for port channel %s: "
                    "member count %d has reached the maximum of %d",
                    member.c_str(), lag.c_str(), member_count, effective_max);
            return task_failed;
        }
    }

    // LACP-only member options (lacp_key / lacp_prio) are only meaningful
    // for lacp LAGs; skip them for static (manual) bundling.
    string lag_type = "lacp";
    vector<FieldValueTuple> lag_fvs;
    m_cfgLagTable.get(lag, lag_fvs);
    for (auto &fv : lag_fvs)
    {
        if (fv.first == "lag_type" && fv.second == "static")
        {
            lag_type = "static";
        }
    }

    int port_priority = -1;
    {
        vector<FieldValueTuple> member_fvs;
        m_cfgLagMemberTable.get(lag + config_db_key_delimiter + member, member_fvs);
        for (auto &fv : member_fvs)
        {
            if (fv.first == "port_priority")
            {
                port_priority = -1;
                parseU16(fv.second, port_priority);
            }
        }
    }

    uint16_t keyId = generateLacpKey(lag);
    cmd.str("");
    cmd.clear();

    // Set admin down LAG member (required by teamd) and enslave it
    // ip link set dev <member> down;
    // teamdctl <port_channel_name> port config update <member> { "lacp_key": <lacp_key>, "lacp_prio": <port_priority>, "link_watch": { "name": "ethtool" } };
    // teamdctl <port_channel_name> port add <member>;
    cmd << IP_CMD << " link set dev " << shellquote(member) << " down; ";
    cmd << TEAMDCTL_CMD << " " << shellquote(lag) << " port config update " << shellquote(member) << " '{";
    bool first = true;
    if (lag_type == "lacp")
    {
        cmd << "\"lacp_key\":" << keyId;
        first = false;
        if (port_priority >= 0)
        {
            cmd << ",\"lacp_prio\":" << port_priority;
        }
    }
    if (!first)
    {
        cmd << ",";
    }
    cmd << "\"link_watch\": {\"name\": \"ethtool\"} }'; ";
    cmd << TEAMDCTL_CMD << " " << shellquote(lag) << " port add " << shellquote(member);

    if (exec(cmd.str(), res) != 0)
    {
        // teamdctl port add command will fail when the member port is not
        // set to admin status down; it is possible that some other processes
        // or users (e.g. portmgrd) are executing the command to bring up the
        // member port while adding this port into the port channel. This piece
        // of code will check if the port is set to admin status up. If yes,
        // it will retry to add the port into the port channel.
        if (checkPortIffUp(member))
        {
            SWSS_LOG_INFO("Failed to add %s to port channel %s, retry...",
                    member.c_str(), lag.c_str());
            return task_need_retry;
        }
        else
        {
            SWSS_LOG_ERROR("Failed to add %s to port channel %s",
                    member.c_str(), lag.c_str());
            return task_failed;
        }
    }

    vector<FieldValueTuple> fvs;
    m_cfgPortTable.get(member, fvs);

    // Get the member admin status
    auto it = find_if(fvs.begin(), fvs.end(), [](const FieldValueTuple &fv) {
            return fv.first == "admin_status";
            });

    string admin_status = DEFAULT_ADMIN_STATUS_STR;
    if (it != fvs.end())
    {
        admin_status = it->second;
    }

    // Get the LAG MTU (by default 9100)
    // Member port will inherit master's MTU attribute
    m_cfgLagTable.get(lag, fvs);
    it = find_if(fvs.begin(), fvs.end(), [](const FieldValueTuple &fv) {
            return fv.first == "mtu";
            });

    string mtu = DEFAULT_MTU_STR;
    if (it != fvs.end())
    {
        mtu = it->second;
    }

    // ip link set dev <member> [up|down]
    cmd.str(string());
    cmd << IP_CMD << " link set dev " << shellquote(member) << " " << shellquote(admin_status);
    EXEC_WITH_ERROR_THROW(cmd.str(), res);

    fvs.clear();
    FieldValueTuple fv("mtu", mtu);
    fvs.push_back(fv);
    m_appPortTable.set(member, fvs);

    SWSS_LOG_NOTICE("Add %s to port channel %s", member.c_str(), lag.c_str());

    return task_success;
}

// Once a port is removed from from the master, both the admin status and the
// MTU will be re-set to its original value.
bool TeamMgr::removeLagMember(const string &lag, const string &member)
{
    SWSS_LOG_ENTER();

    stringstream cmd;
    string res;

    // teamdctl <port_channel_name> port remove <member>;
    cmd << TEAMDCTL_CMD << " " << lag << " port remove " << member << "; ";

    vector<FieldValueTuple> fvs;
    m_cfgPortTable.get(member, fvs);

    // Re-configure port MTU and admin status (by default 9100 and up)
    string admin_status = DEFAULT_ADMIN_STATUS_STR;
    string mtu = DEFAULT_MTU_STR;
    for (auto i : fvs)
    {
        if (fvField(i) == "admin_status")
        {
            admin_status = fvValue(i);
        }
        else if (fvField(i) == "mtu")
        {
            mtu = fvValue(i);
        }
    }

    // ip link set dev <port_name> [up|down];
    // ip link set dev <port_name> mtu
    cmd << IP_CMD << " link set dev " << shellquote(member) << " " << shellquote(admin_status) << "; ";
    cmd << IP_CMD << " link set dev " << shellquote(member) << " mtu " << shellquote(mtu);

    EXEC_WITH_ERROR_THROW(cmd.str(), res);
    fvs.clear();
    FieldValueTuple fv("admin_status", admin_status);
    fvs.push_back(fv);
    fv = FieldValueTuple("mtu", mtu);
    fvs.push_back(fv);
    m_appPortTable.set(member, fvs);

    SWSS_LOG_NOTICE("Remove %s from port channel %s", member.c_str(), lag.c_str());

    return true;
}
