#include <l1_native/numa.hpp>
#include <cstdlib>
#include <cstring>

#if defined(__linux__)
#include <dlfcn.h>
#include <mutex>
#endif

namespace l1_native {

#if defined(__linux__)
static void* libnuma = nullptr;
static int (*fn_numa_available)(void) = nullptr;
static int (*fn_numa_node_of_cpu)(int cpu) = nullptr;
static void* (*fn_numa_alloc_onnode)(size_t size, int node) = nullptr;
static void (*fn_numa_free)(void* ptr) = nullptr;
static std::once_flag init_flag;

static void init_numa() {
    libnuma = dlopen("libnuma.so.1", RTLD_NOW);
    if (!libnuma) libnuma = dlopen("libnuma.so", RTLD_NOW);
    if (!libnuma) return;
    fn_numa_available = reinterpret_cast<int (*)(void)>(dlsym(libnuma, "numa_available"));
    fn_numa_node_of_cpu = reinterpret_cast<int (*)(int)>(dlsym(libnuma, "numa_node_of_cpu"));
    fn_numa_alloc_onnode = reinterpret_cast<void* (*)(size_t, int)>(dlsym(libnuma, "numa_alloc_onnode"));
    fn_numa_free = reinterpret_cast<void (*)(void*)>(dlsym(libnuma, "numa_free"));
    if (!fn_numa_available || !fn_numa_node_of_cpu || !fn_numa_alloc_onnode || !fn_numa_free) {
        fn_numa_available = nullptr;
        fn_numa_node_of_cpu = nullptr;
        fn_numa_alloc_onnode = nullptr;
        fn_numa_free = nullptr;
    }
}

bool numa_available() noexcept {
    std::call_once(init_flag, init_numa);
    return fn_numa_available && fn_numa_available() >= 0;
}

int numa_node_of_cpu(unsigned int cpu) noexcept {
    std::call_once(init_flag, init_numa);
    if (!fn_numa_node_of_cpu) return -1;
    return fn_numa_node_of_cpu(static_cast<int>(cpu));
}

void* numa_alloc_onnode(std::size_t size, int node) noexcept {
    std::call_once(init_flag, init_numa);
    if (!fn_numa_alloc_onnode || node < 0) return nullptr;
    return fn_numa_alloc_onnode(size, node);
}

void numa_free(void* ptr) noexcept {
    if (!ptr) return;
    std::call_once(init_flag, init_numa);
    if (fn_numa_free) fn_numa_free(ptr);
    else std::free(ptr);
}
#else
bool numa_available() noexcept { return false; }
int numa_node_of_cpu(unsigned int) noexcept { return -1; }
void* numa_alloc_onnode(std::size_t, int) noexcept { return nullptr; }
void numa_free(void*) noexcept {}
#endif

} // namespace l1_native
