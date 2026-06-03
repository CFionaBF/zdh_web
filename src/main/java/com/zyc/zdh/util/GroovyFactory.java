package com.zyc.zdh.util;

import groovy.lang.GroovyClassLoader;
import org.codehaus.groovy.control.CompilerConfiguration;
import org.codehaus.groovy.control.customizers.ImportCustomizer;
import org.codehaus.groovy.control.customizers.SecureASTCustomizer;
import org.codehaus.groovy.jsr223.GroovyScriptEngineImpl;
import org.kohsuke.groovy.sandbox.GroovyValueFilter;
import org.kohsuke.groovy.sandbox.SandboxTransformer;

import javax.script.*;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

public class GroovyFactory {

    private static final Set<String> BLOCKED_CLASSES = new HashSet<>(Arrays.asList(
            "java.lang.Runtime",
            "java.lang.ProcessBuilder",
            "java.lang.Process",
            "java.lang.System",
            "java.lang.Thread",
            "java.lang.ThreadGroup",
            "java.lang.Class",
            "java.lang.ClassLoader",
            "java.lang.Compiler",
            "java.io.File",
            "java.io.FileInputStream",
            "java.io.FileOutputStream",
            "java.io.FileReader",
            "java.io.FileWriter",
            "java.io.RandomAccessFile",
            "java.nio.file.Files",
            "java.nio.file.Paths",
            "java.net.Socket",
            "java.net.ServerSocket",
            "java.net.URL",
            "java.net.URLClassLoader",
            "javax.script.ScriptEngine",
            "javax.script.ScriptEngineManager",
            "groovy.lang.GroovyShell",
            "groovy.lang.GroovyClassLoader",
            "groovy.util.Eval",
            "org.codehaus.groovy.runtime.ProcessGroovyMethods",
            "org.codehaus.groovy.runtime.DefaultGroovyStaticMethods"
    ));

    private static final Set<String> BLOCKED_METHODS = new HashSet<>(Arrays.asList(
            "execute",
            "exec",
            "getRuntime",
            "halt",
            "exit",
            "forName",
            "loadClass",
            "newInstance",
            "load",
            "getClassLoader",
            "getClass",
            "getMetaClass",
            "setMetaClass",
            "invokeMethod",
            "getProperty",
            "setProperty",
            "evaluate",
            "setSecurityManager",
            "wait",
            "notify",
            "notifyAll"
    ));

    private static final GroovyValueFilter SANDBOX = new GroovyValueFilter() {
        @Override
        public Object onMethodCall(Invoker invoker, Object receiver, String method, Object... args) throws Throwable {
            denyMethod(method);
            denyReceiver(receiver);
            return super.onMethodCall(invoker, receiver, method, args);
        }

        @Override
        public Object onStaticCall(Invoker invoker, Class receiver, String method, Object... args) throws Throwable {
            denyMethod(method);
            denyClass(receiver);
            return super.onStaticCall(invoker, receiver, method, args);
        }

        @Override
        public Object onNewInstance(Invoker invoker, Class receiver, Object... args) throws Throwable {
            denyClass(receiver);
            return super.onNewInstance(invoker, receiver, args);
        }

        @Override
        public Object onGetProperty(Invoker invoker, Object receiver, String property) throws Throwable {
            if (BLOCKED_METHODS.contains(property)) {
                throw new SecurityException("blocked property: " + property);
            }
            denyReceiver(receiver);
            return super.onGetProperty(invoker, receiver, property);
        }
    };

    private static void denyMethod(String method) {
        if (method != null && BLOCKED_METHODS.contains(method)) {
            throw new SecurityException("blocked method: " + method);
        }
    }

    private static void denyClass(Class<?> clazz) {
        if (clazz != null && BLOCKED_CLASSES.contains(clazz.getName())) {
            throw new SecurityException("blocked class: " + clazz.getName());
        }
    }

    private static void denyReceiver(Object receiver) {
        if (receiver == null) {
            return;
        }
        if (receiver instanceof Class) {
            denyClass((Class<?>) receiver);
            return;
        }
        denyClass(receiver.getClass());
    }

    private static ScriptEngine secureEngine() {
        SecureASTCustomizer secure = new SecureASTCustomizer();
        secure.setIndirectImportCheckEnabled(true);
        List<String> blockedImports = new ArrayList<>(BLOCKED_CLASSES);
        secure.setImportsBlacklist(blockedImports);
        secure.setStaticImportsBlacklist(blockedImports);
        secure.setStarImportsBlacklist(Arrays.asList(
                "java.lang.reflect",
                "java.net",
                "java.io",
                "java.nio.file",
                "groovy.lang",
                "org.codehaus.groovy.runtime"
        ));
        secure.setReceiversClassesBlackList(Arrays.asList(
                java.lang.Runtime.class,
                java.lang.ProcessBuilder.class,
                java.lang.System.class,
                java.lang.Thread.class,
                java.lang.Class.class,
                java.lang.ClassLoader.class,
                java.io.File.class
        ));
        ImportCustomizer imports = new ImportCustomizer();
        CompilerConfiguration config = new CompilerConfiguration();
        config.addCompilationCustomizers(imports, secure, new SandboxTransformer());
        GroovyClassLoader loader = new GroovyClassLoader(GroovyFactory.class.getClassLoader(), config);
        return new GroovyScriptEngineImpl(loader);
    }

    public static Object execExpress(String script, Map<String,Object> params) throws ScriptException {
        ScriptEngine scriptEngine = secureEngine();
        Bindings bindings = scriptEngine.getContext().getBindings(ScriptContext.ENGINE_SCOPE);
        if(params != null && params.size()>0){
            for (String key: params.keySet()){
                bindings.put(key, params.get(key));
            }
        }
        SANDBOX.register();
        try {
            return scriptEngine.eval(script);
        } finally {
            SANDBOX.unregister();
        }
    }

    public static Object execExpress(String script, String function_name, Map<String,Object> params) throws ScriptException, NoSuchMethodException {
        ScriptEngine scriptEngine = secureEngine();
        Bindings bindings = scriptEngine.getContext().getBindings(ScriptContext.ENGINE_SCOPE);
        List<String> list = new ArrayList<>();

        if(params != null && params.size()>0){
            for (String key: params.keySet()){
                bindings.put(key, params.get(key));
                list.add(params.get(key).toString());
            }
        }
        SANDBOX.register();
        try {
            scriptEngine.eval(script);
            return ((Invocable)scriptEngine).invokeFunction(function_name, list.toArray());
        } finally {
            SANDBOX.unregister();
        }
    }

}
