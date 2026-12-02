#include "diagnostics_tools.hpp"

#include <arpa/inet.h>
#include <cerrno>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <netinet/in.h>
#include <poll.h>
#include <sstream>
#include <string>
#include <sys/resource.h>
#include <sys/socket.h>
#include <unistd.h>
#include <vector>

#include "../core/net_utils.hpp"
#include "runtime_tools.hpp"
#include "setup_tools.hpp"

namespace samurai::mcp {

namespace {

using samurai::core::json::Value;

std::string ReadTrimmedFile(const std::string& path) {
  std::ifstream f(path);
  if (!f.is_open()) return "";
  std::string s;
  std::getline(f, s);
  while (!s.empty() && (s.back() == '\n' || s.back() == '\r' || s.back() == ' ')) {
    s.pop_back();
  }
  return s;
}

std::size_t CountQueueDirs(const std::string& path, const std::string& prefix) {
  DIR* dir = opendir(path.c_str());
  if (!dir) return 0;
  std::size_t count = 0;
  while (struct dirent* ent = readdir(dir)) {
    if (std::strncmp(ent->d_name, prefix.c_str(), prefix.size()) == 0) {
      ++count;
    }
  }
  closedir(dir);
  return count;
}

bool PathExists(const std::string& path) {
  return ::access(path.c_str(), F_OK) == 0;
}

std::uint64_t ReadCapEffHex() {
  std::ifstream f("/proc/self/status");
  std::string line;
  while (std::getline(f, line)) {
    if (line.rfind("CapEff:", 0) == 0) {
      std::string hex = line.substr(7);
      try {
        return std::stoull(hex, nullptr, 16);
      } catch (...) {
        return 0;
      }
    }
  }
  return 0;
}

bool HasCap(std::uint64_t cap_eff, int cap_bit) {
  return (cap_eff & (1ULL << cap_bit)) != 0;
}

}  // namespace

ToolResult HandleHostCapabilities(const Value& args) {
  (void)args;
  Value out = Value::Object();
  out.set("host", HostMetadataJson());

  // Network interfaces from /sys/class/net
  Value nics = Value::Array();
  DIR* net_dir = opendir("/sys/class/net");
  if (net_dir) {
    while (struct dirent* ent = readdir(net_dir)) {
      std::string name = ent->d_name;
      if (name == "." || name == "..") continue;
      const std::string base = "/sys/class/net/" + name;
      Value nic = Value::Object();
      nic.set("name", Value::Str(name));
      nic.set("operstate", Value::Str(ReadTrimmedFile(base + "/operstate")));
      nic.set("mac", Value::Str(ReadTrimmedFile(base + "/address")));
      std::string mtu_s = ReadTrimmedFile(base + "/mtu");
      if (!mtu_s.empty()) {
        try {
          nic.set("mtu", Value::Int(std::stoll(mtu_s)));
        } catch (...) {}
      }
      std::string speed_s = ReadTrimmedFile(base + "/speed");
      if (!speed_s.empty()) {
        try {
          long long spd = std::stoll(speed_s);
          if (spd > 0) nic.set("speed_mbps", Value::Int(spd));
        } catch (...) {}
      }
      nic.set("rx_queues", Value::Int(static_cast<std::int64_t>(CountQueueDirs(base + "/queues", "rx-"))));
      nic.set("tx_queues", Value::Int(static_cast<std::int64_t>(CountQueueDirs(base + "/queues", "tx-"))));
      nic.set("is_loopback", Value::Bool(name == "lo"));
      nics.push_back(std::move(nic));
    }
    closedir(net_dir);
  }
  out.set("nics", std::move(nics));

  // HugePages from /proc/meminfo
  long long hp_total = 0;
  long long hp_free = 0;
  std::ifstream meminfo("/proc/meminfo");
  std::string line;
  while (std::getline(meminfo, line)) {
    if (line.rfind("HugePages_Total:", 0) == 0) {
      std::istringstream iss(line.substr(16));
      iss >> hp_total;
    } else if (line.rfind("HugePages_Free:", 0) == 0) {
      std::istringstream iss(line.substr(15));
      iss >> hp_free;
    }
  }
  Value hp = Value::Object();
  hp.set("total", Value::Int(hp_total));
  hp.set("free", Value::Int(hp_free));
  out.set("hugepages", std::move(hp));

  // Effective Linux capabilities (CAP_NET_ADMIN=12, CAP_NET_RAW=13, CAP_SYS_ADMIN=21, CAP_BPF=39)
  std::uint64_t cap_eff = ReadCapEffHex();
  Value caps = Value::Object();
  caps.set("uid", Value::Int(static_cast<std::int64_t>(::geteuid())));
  caps.set("cap_net_admin", Value::Bool(HasCap(cap_eff, 12)));
  caps.set("cap_net_raw", Value::Bool(HasCap(cap_eff, 13)));
  caps.set("cap_sys_admin", Value::Bool(HasCap(cap_eff, 21)));
  caps.set("cap_bpf", Value::Bool(HasCap(cap_eff, 39)));
  out.set("capabilities", std::move(caps));

  // RLIMIT_NOFILE
  struct rlimit rl{};
  if (::getrlimit(RLIMIT_NOFILE, &rl) == 0) {
    Value nofile = Value::Object();
    nofile.set("soft", Value::Int(static_cast<std::int64_t>(rl.rlim_cur)));
    nofile.set("hard", Value::Int(static_cast<std::int64_t>(rl.rlim_max)));
    out.set("rlimit_nofile", std::move(nofile));
  }

  // Accelerators / kernel-bypass devices
  Value accel = Value::Object();
  accel.set("cuda_device_present", Value::Bool(PathExists("/dev/nvidia0") || PathExists("/dev/nvidiactl")));
  accel.set("infiniband_rdma_present", Value::Bool(PathExists("/dev/infiniband")));
  accel.set("vfio_iommu_present", Value::Bool(PathExists("/dev/vfio/vfio")));
  accel.set("bpf_fs_present", Value::Bool(PathExists("/sys/fs/bpf")));
  accel.set("so_timestamping_supported", Value::Bool(true));
  out.set("accelerators", std::move(accel));

  return MakeToolSuccess(std::move(out));
}

ToolResult HandleDoctor(const Value& args) {
  DoctorOptions opts;
  if (const Value* v = args.find("client"); v && v->is_string() && !v->as_string().empty()) {
    opts.client = v->as_string();
  }
  return MakeToolSuccess(BuildDoctorReport(opts));
}

ToolResult HandleNetPreflight(const Value& args, const SafetyConfig& safety) {
  std::string err;
  SafetyConfig eff = EffectiveSafetyConfig(args, safety, &err);
  if (!err.empty()) return MakeToolError(err);

  const Value* target_v = args.find("target");
  if (!target_v || !target_v->is_string() || target_v->as_string().empty()) {
    return MakeToolError("target is required");
  }
  const std::string target = target_v->as_string();

  std::string resolved_ip;
  auto gate = ResolveMcpTarget(target, eff, resolved_ip);
  if (!gate.ok) {
    return MakeToolError(std::string("Target safety gate rejected target: ") + gate.reason);
  }

  int port = 80;
  if (const Value* v = args.find("port"); v && v->is_number()) {
    port = static_cast<int>(v->as_int(80));
    if (port < 1 || port > 65535) return MakeToolError("port must be 1..65535");
  }

  bool requested_custom_tcp = false;
  if (const Value* v = args.find("custom_tcp"); v && v->is_bool()) {
    requested_custom_tcp = v->as_bool(false);
  }
  if (const Value* v = args.find("wire"); v && v->is_string() && !v->as_string().empty()) {
    requested_custom_tcp = true;
  }

  auto ctcp = ResolveCustomTcpEnv(args, resolved_ip, port, requested_custom_tcp);

  // Non-blocking TCP reachability probe
  bool tcp_reachable = false;
  int tcp_errno = 0;
  std::string tcp_error;
  int timeout_ms = 1500;
  if (const Value* v = args.find("timeout_ms"); v && v->is_number()) {
    int t = static_cast<int>(v->as_int(1500));
    if (t >= 100 && t <= 10000) timeout_ms = t;
  }

  int fd = ::socket(AF_INET, SOCK_STREAM, 0);
  if (fd >= 0) {
    int flags = ::fcntl(fd, F_GETFL, 0);
    if (flags >= 0) ::fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(static_cast<uint16_t>(port));
    ::inet_pton(AF_INET, resolved_ip.c_str(), &addr.sin_addr);

    int rc = ::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr));
    if (rc == 0) {
      tcp_reachable = true;
    } else if (errno == EINPROGRESS) {
      struct pollfd pfd{};
      pfd.fd = fd;
      pfd.events = POLLOUT;
      int prc = ::poll(&pfd, 1, timeout_ms);
      if (prc > 0 && (pfd.revents & POLLOUT)) {
        int so_err = 0;
        socklen_t len = sizeof(so_err);
        if (::getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &len) == 0 && so_err == 0) {
          tcp_reachable = true;
        } else {
          tcp_errno = so_err;
          tcp_error = std::strerror(so_err);
        }
      } else if (prc == 0) {
        tcp_errno = ETIMEDOUT;
        tcp_error = "connect timed out";
      } else {
        tcp_errno = errno;
        tcp_error = std::strerror(errno);
      }
    } else {
      tcp_errno = errno;
      tcp_error = std::strerror(errno);
    }
    ::close(fd);
  } else {
    tcp_errno = errno;
    tcp_error = std::strerror(errno);
  }

  Value out = Value::Object();
  out.set("target", Value::Str(target));
  out.set("resolved_ip", Value::Str(resolved_ip));
  out.set("port", Value::Int(port));
  out.set("safety_allowed", Value::Bool(true));
  out.set("tcp_reachable", Value::Bool(tcp_reachable));
  if (!tcp_reachable) {
    out.set("tcp_errno", Value::Int(tcp_errno));
    out.set("tcp_error", Value::Str(tcp_error));
  }
  out.set("custom_tcp", ctcp.summary_json.is_null() ? Value::Object() : ctcp.summary_json);
  if (!ctcp.error.empty()) out.set("custom_tcp_error", Value::Str(ctcp.error));
  return MakeToolSuccess(std::move(out));
}

ToolResult HandleGpuInspect(const Value& args) {
  (void)args;
  namespace fs = std::filesystem;
  std::error_code ec;

  Value out = Value::Object();
  out.set("host", HostMetadataJson());

  const std::string nv_ver = ReadTrimmedFile("/proc/driver/nvidia/version");
  out.set("nvidia_driver_loaded", Value::Bool(!nv_ver.empty()));
  if (!nv_ver.empty()) out.set("nvidia_driver_version", Value::Str(nv_ver));

  bool nvidia_peermem = false;
  bool vfio_pci = false;
  {
    std::ifstream mods("/proc/modules");
    std::string line;
    while (std::getline(mods, line)) {
      if (line.rfind("nvidia_peermem ", 0) == 0) nvidia_peermem = true;
      if (line.rfind("vfio_pci ", 0) == 0) vfio_pci = true;
    }
  }
  out.set("nvidia_peermem_loaded", Value::Bool(nvidia_peermem));
  out.set("vfio_pci_loaded", Value::Bool(vfio_pci));

  // Enumerate /proc/driver/nvidia/gpus/*/information
  Value nvidia_gpus = Value::Array();
  if (fs::is_directory("/proc/driver/nvidia/gpus", ec)) {
    for (const auto& ent : fs::directory_iterator("/proc/driver/nvidia/gpus", ec)) {
      if (!ent.is_directory(ec)) continue;
      Value gpu = Value::Object();
      gpu.set("bus_id", Value::Str(ent.path().filename().string()));
      std::ifstream info(ent.path() / "information");
      std::string line;
      while (std::getline(info, line)) {
        const auto colon = line.find(':');
        if (colon == std::string::npos) continue;
        std::string k = line.substr(0, colon);
        std::string v = line.substr(colon + 1);
        while (!v.empty() && (v.front() == ' ' || v.front() == '\t')) v.erase(v.begin());
        while (!v.empty() && (v.back() == '\r' || v.back() == '\n' || v.back() == ' ')) v.pop_back();
        if (k == "Model") gpu.set("model", Value::Str(v));
        else if (k == "Bus Location") gpu.set("bus_location", Value::Str(v));
        else if (k == "GPU UUID") gpu.set("uuid", Value::Str(v));
      }
      nvidia_gpus.push_back(std::move(gpu));
    }
  }
  out.set("nvidia_gpus", std::move(nvidia_gpus));

  // Scan PCIe devices for NVIDIA (0x10de) and Mellanox (0x15b3) BAR1/resource sizes
  Value pcie_devices = Value::Array();
  if (fs::is_directory("/sys/bus/pci/devices", ec)) {
    for (const auto& ent : fs::directory_iterator("/sys/bus/pci/devices", ec)) {
      const std::string vendor = ReadTrimmedFile((ent.path() / "vendor").string());
      if (vendor != "0x10de" && vendor != "0x15b3") continue;
      Value dev = Value::Object();
      dev.set("bdf", Value::Str(ent.path().filename().string()));
      dev.set("vendor", Value::Str(vendor == "0x10de" ? "nvidia" : "mellanox"));
      dev.set("device_id", Value::Str(ReadTrimmedFile((ent.path() / "device").string())));
      dev.set("class", Value::Str(ReadTrimmedFile((ent.path() / "class").string())));
      dev.set("numa_node", Value::Str(ReadTrimmedFile((ent.path() / "numa_node").string())));
      std::ifstream res_file(ent.path() / "resource");
      std::string rline;
      int bar_idx = 0;
      Value bars = Value::Array();
      while (std::getline(res_file, rline) && bar_idx < 6) {
        std::istringstream iss(rline);
        std::string start_s, end_s, flags_s;
        if (iss >> start_s >> end_s >> flags_s) {
          unsigned long long st = 0, en = 0;
          try {
            st = std::stoull(start_s, nullptr, 16);
            en = std::stoull(end_s, nullptr, 16);
          } catch (...) {}
          if (en > st) {
            Value b = Value::Object();
            b.set("bar", Value::Int(bar_idx));
            b.set("size_bytes", Value::Int(static_cast<std::int64_t>(en - st + 1ULL)));
            bars.push_back(std::move(b));
          }
        }
        ++bar_idx;
      }
      dev.set("bars", std::move(bars));
      pcie_devices.push_back(std::move(dev));
    }
  }
  out.set("pcie_accelerators", std::move(pcie_devices));

  Value libs = Value::Object();
  libs.set("cuda_device_present", Value::Bool(PathExists("/dev/nvidia0") || PathExists("/dev/nvidiactl")));
  libs.set("infiniband_rdma_present", Value::Bool(PathExists("/dev/infiniband")));
  libs.set("libgpu_packet_cuda_present",
           Value::Bool(PathExists("samurai/libgpu_packet_cuda.so") ||
                       PathExists("/usr/local/lib/libgpu_packet_cuda.so") ||
                       PathExists("build/libgpu_packet_cuda.so")));
  libs.set("gpu_worker_bin", Value::Str(FindNativeBinary({"samurai_gpu_worker"})));
  libs.set("doca_worker_bin", Value::Str(FindNativeBinary({"samurai_doca_worker"})));
  libs.set("dpdk_worker_bin", Value::Str(FindNativeBinary({"samurai_dpdk_worker"})));
  out.set("runtime_readiness", std::move(libs));

  return MakeToolSuccess(std::move(out));
}

ToolResult HandleXdpInspect(const Value& args, const SafetyConfig& safety) {
  namespace fs = std::filesystem;
  std::error_code ec;

  std::string err;
  const SafetyConfig eff = EffectiveSafetyConfig(args, safety, &err);
  if (!err.empty()) return MakeToolError(err);

  Value out = Value::Object();
  out.set("bpf_fs_mounted", Value::Bool(PathExists("/sys/fs/bpf")));
  out.set("xdp_prog_present",
          Value::Bool(PathExists("samurai/xdp/xdp_prog.o") || PathExists("xdp_prog.o") ||
                      PathExists("/usr/local/share/samurai/xdp_prog.o")));
  out.set("xdp_sender_so_present",
          Value::Bool(PathExists("samurai/xdp_sender.so") || PathExists("samurai/xdp/xdp_sender.so")));
  out.set("afxdp_worker_bin", Value::Str(FindNativeBinary({"samurai_afxdp_worker"})));
  out.set("afpacket_worker_bin", Value::Str(FindNativeBinary({"samurai_afpacket_worker"})));

  std::string target_ip = "127.0.0.1";
  std::string raw_target;
  if (const Value* tv = args.find("target"); tv && tv->is_string() && !tv->as_string().empty()) {
    raw_target = tv->as_string();
    auto chk = ResolveMcpTarget(raw_target, eff, target_ip);
    if (!chk.ok) {
      return MakeToolError(std::string("Target safety gate rejected target: ") + chk.reason);
    }
  }
  int port = 80;
  if (const Value* pv = args.find("port"); pv && pv->is_number()) {
    port = static_cast<int>(pv->as_int(80));
  }

  out.set("local_ip", Value::Str(samurai::core::GetLocalIp()));
  out.set("gateway_mac", Value::Str(samurai::core::GetGatewayMac(raw_target.empty() ? "" : target_ip)));

  auto ctcp = ResolveCustomTcpEnv(args, target_ip, port, true);
  out.set("resolved_wire_env", ctcp.summary_json.is_null() ? Value::Object() : ctcp.summary_json);
  if (!ctcp.error.empty()) out.set("wire_env_error", Value::Str(ctcp.error));

  Value nics = Value::Array();
  if (fs::is_directory("/sys/class/net", ec)) {
    for (const auto& ent : fs::directory_iterator("/sys/class/net", ec)) {
      const std::string name = ent.path().filename().string();
      const std::string base = ent.path().string();
      Value nic = Value::Object();
      nic.set("name", Value::Str(name));
      nic.set("operstate", Value::Str(ReadTrimmedFile(base + "/operstate")));
      nic.set("mac", Value::Str(ReadTrimmedFile(base + "/address")));
      nic.set("mtu", Value::Str(ReadTrimmedFile(base + "/mtu")));
      nic.set("rx_queues", Value::Int(static_cast<std::int64_t>(CountQueueDirs(base + "/queues", "rx-"))));
      nic.set("tx_queues", Value::Int(static_cast<std::int64_t>(CountQueueDirs(base + "/queues", "tx-"))));
      nics.push_back(std::move(nic));
    }
  }
  out.set("nics", std::move(nics));

  const std::uint64_t cap_eff = ReadCapEffHex();
  Value caps = Value::Object();
  caps.set("cap_net_admin", Value::Bool(HasCap(cap_eff, 12)));
  caps.set("cap_net_raw", Value::Bool(HasCap(cap_eff, 13)));
  caps.set("cap_sys_admin", Value::Bool(HasCap(cap_eff, 21)));
  caps.set("cap_bpf", Value::Bool(HasCap(cap_eff, 39)));
  out.set("capabilities", std::move(caps));
  return MakeToolSuccess(std::move(out));
}

}  // namespace samurai::mcp
