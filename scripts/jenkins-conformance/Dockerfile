FROM jenkins/jenkins:2.580.3-lts-jdk21
USER 1000:1000
RUN jenkins-plugin-cli --latest false --plugins \
    docker-plugin:1337.v3ca_fd1b_b_25ef \
    credentials-binding:728.v902a_273b_8947
COPY configure.groovy /usr/share/jenkins/ref/init.groovy.d/configure.groovy