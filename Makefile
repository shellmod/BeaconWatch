CC      = x86_64-w64-mingw32-gcc
CFLAGS  = -std=c11 -Wall -Wextra -O2
LDFLAGS = -lws2_32 -liphlpapi -ldnsapi
TARGET  = BeaconWatch.exe

SRCS = main.c \
       capture/capture.c \
       beacon/beacon.c \
       dns/dns.c \
       exfil/exfil.c \
       tls/tls.c \
       report/report.c

OBJS = $(SRCS:.c=.o)

all: $(TARGET)

$(TARGET): $(OBJS)
	$(CC) $(CFLAGS) -o $@ $^ $(LDFLAGS)

%.o: %.c
	$(CC) $(CFLAGS) -c -o $@ $<

clean:
	rm -f $(OBJS) $(TARGET)

.PHONY: all clean
