.if !${MACHINE_ABI:Mpurecap}
MDSRCS+= \
	bzero.c \
	memchr.S \
	memset.S \
	strlen.S \
	strnlen.S \
	strchrnul.S \
	strrchr.S

# Hybrid CHERI needs a tag-preserving memcpy and friends
.if !${MACHINE_CPU:Mcheri}
MDSRCS+= \
	bcopy.c \
	memcpy.S
.endif
.endif
