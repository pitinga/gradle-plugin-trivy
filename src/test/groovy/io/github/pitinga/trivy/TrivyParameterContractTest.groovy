package io.github.pitinga.trivy

import org.junit.jupiter.api.Test
import static org.junit.jupiter.api.Assertions.*

class TrivyParameterContractTest {
    @Test
    void everyDocumentedFlagHasAPropertyAndNativeSpelling() {
        TrivyArguments.contract().flags.each { flag ->
            def ext = new TrivyExtension()
            assertNotNull(ext.metaClass.hasProperty(ext, flag.name))
            def sample = flag.type == 'bool' ? false : flag.type == 'int' ? 0 : 'example'
            ext.setProperty(flag.name as String, sample)
            assertEquals(['--' + flag.flag + '=' + sample], TrivyArguments.flags(TrivyArguments.options(ext)))
        }
        assertTrue(TrivyArguments.options(new TrivyExtension()).isEmpty())
    }
    @Test
    void explicitFalseListsAndZeroArePreserved() {
        def ext = new TrivyExtension(skipDirs:['a b','c'], exitCode:0, ignoreUnfixed:false)
        assertEquals(['--exit-code=0','--ignore-unfixed=false','--skip-dirs=a b','--skip-dirs=c'], TrivyArguments.flags(TrivyArguments.options(ext)))
        assertEquals(['vex','repo','download'], TrivyArguments.words('vex repo download'))
        ext.options = [futureFlag:true]
        assertTrue(TrivyArguments.flags(TrivyArguments.options(ext)).contains('--future-flag=true'))
    }
}
