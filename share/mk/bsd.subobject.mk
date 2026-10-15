# This file processes sub-objects bounds options and sets
# _CHERI_SUBOBJECT_CFLAGS.  Consumers should include it and append
# ${_CHERI_SUBOBJECT_CFLAGS} to the locally relevant CFLAGS variable.

.if ${OPT_CHERI_SUBOBJECT_BOUNDS} != "none"
# Require opt-in for now
CHERI_SUBOBJECT_BOUNDS_MAX?=	conservative
.  if !${__CHERI_SUBOBJECT_BOUNDS_OPTIONS:M${CHERI_SUBOBJECT_BOUNDS_MAX}}
.  error Invalid CHERI_SUBOBJECT_BOUNDS_MAX (${CHERI_SUBOBJECT_BOUNDS_MAX})
.  endif
.  for sb in ${__CHERI_SUBOBJECT_BOUNDS_OPTIONS}
.    if ${sb} == ${CHERI_SUBOBJECT_BOUNDS_MAX} || ${sb} == ${OPT_CHERI_SUBOBJECT_BOUNDS}
       _CHERI_SUBOBJECT_BOUNDS:=	${sb}
.      break
.    endif
.  endfor
_CHERI_SUBOBJECT_CFLAGS:=	-Xclang -cheri-bounds=${_CHERI_SUBOBJECT_BOUNDS}
.  if ${MK_CHERI_SUBOBJECT_BOUNDS_DEBUG} == "yes"
_CHERI_SUBOBJECT_CFLAGS:= ${_CHERI_SUBOBJECT_CFLAGS} -mllvm -cheri-subobject-bounds-clear-swperm=2
.  endif
.else
_CHERI_SUBOBJECT_CFLAGS=
.endif
