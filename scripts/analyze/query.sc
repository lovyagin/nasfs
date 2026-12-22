import io.shiftleft.semanticcpg.language.*
import io.joern.dataflowengineoss.language.*

@main def analyze(graph: String, mode: String, name: String): Unit = {
  importCpg(graph)
  val pattern = java.util.regex.Pattern.quote(name)
  def methods = cpg.method.name(pattern).filterNot(_.isExternal)
  def calls = cpg.call.name("open|openat|fopen|read|write|close|rename|unlink|uv_fs_.*")
  def show(rows: List[?]): Unit = rows.foreach(println)
  if (Set("inspect", "callers", "callees").contains(mode) && methods.size == 0)
    throw new IllegalArgumentException(s"No definition found for $name")
  mode match {
    case "functions" => show(cpg.method.filterNot(_.isExternal).map(m => (m.filename, m.lineNumber, m.name)).l)
    case "callers" => show(methods.callIn.map(c => (c.method.name, c.lineNumber, c.code)).l)
    case "callees" => show(methods.callOut.map(c => (c.lineNumber, c.name, c.code)).l)
    case "files" => show(calls.map(c => (c.method.filename, c.lineNumber, c.code)).l)
    case "inspect" =>
      println("AST")
      show(methods.ast.map(n => (n.label, n.code)).l)
      println("CFG edges")
      show(methods.cfgNode.flatMap(n => n.cfgNext.map(next => (n.code, next.code))).l)
      println("Data flow: parameters to call arguments")
      show(methods.callOut.argument.reachableByFlows(methods.parameter).p)
  }
}
