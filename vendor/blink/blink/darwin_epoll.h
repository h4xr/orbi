#ifndef BLINK_DARWIN_EPOLL_H_
#define BLINK_DARWIN_EPOLL_H_

#include "machine.h"
#include "types.h"

i32 SysDarwinEpollCreate(struct Machine *m, i32 size);
i32 SysDarwinEpollCreate1(struct Machine *m, i32 flags);
i32 SysDarwinEpollCtl(struct Machine *m, i32 epfd, i32 op, i32 fd, i64 eventaddr);
i32 SysDarwinEpollWait(struct Machine *m, i32 epfd, i64 eventsaddr, i32 maxevents, i32 timeout);
i32 SysDarwinEpollPwait(struct Machine *m, i32 epfd, i64 eventsaddr, i32 maxevents, i32 timeout, i64 sigmaskaddr, u64 sigsetsize);
i32 SysDarwinEpollPwait2(struct Machine *m, i32 epfd, i64 eventsaddr, i32 maxevents, i64 timeoutaddr, i64 sigmaskaddr, u64 sigsetsize);

i32 SysDarwinEventfd(struct Machine *m, u32 initval);
i32 SysDarwinEventfd2(struct Machine *m, u32 initval, i32 flags);

void DarwinEpollNotifyClose(int guest_fd);

#endif /* BLINK_DARWIN_EPOLL_H_ */
