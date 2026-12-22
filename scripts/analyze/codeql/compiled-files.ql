import cpp
import semmle.code.cpp.Compilation

from Compilation compilation
select compilation.getAFileCompiled().getAbsolutePath()
