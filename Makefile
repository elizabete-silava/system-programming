CC      = gcc
CFLAGS  = -std=gnu11 -Wall -Wextra -O2
TARGET  = p2pchat
OBJS    = main.o discovery.o net.o crypto.o

all: $(TARGET)

$(TARGET): $(OBJS)
	$(CC) $(CFLAGS) -o $@ $(OBJS)

main.o:      main.c protocol.h crypto.h discovery.h net.h
discovery.o: discovery.c discovery.h protocol.h
net.o:       net.c net.h crypto.h protocol.h
crypto.o:    crypto.c crypto.h

%.o: %.c
	$(CC) $(CFLAGS) -c $< -o $@

clean:
	rm -f $(OBJS) $(TARGET)

.PHONY: all clean
