import com.nirima.jenkins.plugins.docker.DockerCloud
import com.nirima.jenkins.plugins.docker.DockerImagePullStrategy
import com.nirima.jenkins.plugins.docker.DockerTemplate
import com.nirima.jenkins.plugins.docker.DockerTemplateBase
import hudson.model.FreeStyleProject
import hudson.tasks.Shell
import io.jenkins.docker.client.DockerAPI
import io.jenkins.docker.connector.DockerComputerJNLPConnector
import jenkins.model.Jenkins
import org.jenkinsci.plugins.docker.commons.credentials.DockerServerEndpoint

def controller = Jenkins.get()
controller.setNumExecutors(0)
controller.setSlaveAgentPort(50000)

def api = new DockerAPI(new DockerServerEndpoint('tcp://sockguard:2375', null))
def connector = new DockerComputerJNLPConnector().withJenkinsUrl('http://controller:8080/')
def base = new DockerTemplateBase(System.getenv('CONFORMANCE_AGENT_IMAGE'))
base.setNetwork(System.getenv('CONFORMANCE_NETWORK'))
def template = new DockerTemplate(base, connector, 'sockguard-conformance', '/home/jenkins/agent', '1')
template.setName('sockguard-conformance')
template.setPullStrategy(DockerImagePullStrategy.PULL_NEVER)
template.setRemoveVolumes(true)
def cloud = new DockerCloud('sockguard-conformance', api, [template])
cloud.setContainerCap(1)
controller.clouds.add(cloud)
controller.save()

def job = controller.createProject(FreeStyleProject, 'sockguard-conformance')
job.setAssignedLabel(controller.getLabel('sockguard-conformance'))
job.buildersList.add(new Shell('echo SOCKGUARD_JENKINS_AGENT_OK'))
job.save()
job.scheduleBuild2(0)
